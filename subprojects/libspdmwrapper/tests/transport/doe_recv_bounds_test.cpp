// Copyright 2026 Google LLC
//
// Licensed under the Apache License, Version 2.0 (the "License");
// you may not use this file except in compliance with the License.
// You may obtain a copy of the License at
//
//     http://www.apache.org/licenses/LICENSE-2.0
//
// Unless required by applicable law or agreed to in writing, software
// distributed under the License is distributed on an "AS IS" BASIS,
// WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
// See the License for the specific language governing permissions and
// limitations under the License.

// Bounds tests for spdm_device_receive_message_doe().
//
// The DOE transport only touches the device through pread()/pwrite() on
// spdm_conn->pdev.pdev. tests/meson.build links this test with
// --wrap=pread/pwrite (and their 64-bit names), which routes those calls from
// the statically linked library to the __wrap_ functions below. Accesses to the
// fake device's file descriptor are served by FakeDoeDevice; everything else
// goes to the real system call. No hardware is needed.

#include <fcntl.h>
#include <gmock/gmock.h>
#include <gtest/gtest.h>
#include <stdint.h>
#include <stdlib.h>
#include <string.h>
#include <sys/types.h>
#include <unistd.h>

#include <deque>
#include <vector>

extern "C" {
#include <pcie_doe.h>
#include <spdm_conn.h>
#include <spdm_conn_internal.h>
// Must come last: it uses libspdm_return_t and spdm_conn_t without declaring
// them.
#include <pcie_doe_transport.h>

ssize_t __real_pread(int fd, void* buf, size_t count, off_t offset);
ssize_t __real_pread64(int fd, void* buf, size_t count, off64_t offset);
ssize_t __real_pwrite(int fd, const void* buf, size_t count, off_t offset);
ssize_t __real_pwrite64(int fd, const void* buf, size_t count, off64_t offset);
}

namespace {

using ::testing::Each;

constexpr uint32_t kDoeBase = 0x100;
constexpr uint8_t kCanaryByte = 0x5A;
constexpr size_t kGuardSize = 256;

// A DOE mailbox that returns a queued response one DW at a time and clears
// Data Object Ready once the response has been read.
class FakeDoeDevice {
 public:
  explicit FakeDoeDevice(int fd) : fd_(fd) { current_ = this; }
  ~FakeDoeDevice() { current_ = nullptr; }

  FakeDoeDevice(const FakeDoeDevice&) = delete;
  FakeDoeDevice& operator=(const FakeDoeDevice&) = delete;

  static FakeDoeDevice* ForFd(int fd) {
    return (current_ != nullptr && current_->fd_ == fd) ? current_ : nullptr;
  }

  // Queues a response of `dw_count` DWs; DW i holds ResponseDw(i).
  void QueueResponse(size_t dw_count) {
    for (size_t i = 0; i < dw_count; ++i) {
      response_.push_back(ResponseDw(i));
    }
  }

  // Makes the device keep Data Object Ready set no matter how much is read.
  void NeverStopSending() { never_stops_ = true; }

  static uint32_t ResponseDw(size_t index) {
    return 0xA0000000u + static_cast<uint32_t>(index);
  }

  ssize_t Read(void* buf, size_t count, int64_t offset) {
    uint32_t value = 0;
    switch (offset - kDoeBase) {
      case PCIE_DOE_STATUS:
        value = HasData() ? PCIE_DOE_STATUS_DO_RDY : 0;
        break;
      case PCIE_DOE_RD_DATA_MBOX:
        if (never_stops_) {
          value = ResponseDw(dws_read_);
        } else if (!response_.empty()) {
          value = response_.front();
        }
        break;
      default:
        break;
    }
    if (count != sizeof(value)) return -1;
    memcpy(buf, &value, sizeof(value));
    return sizeof(value);
  }

  ssize_t Write(const void* buf, size_t count, int64_t offset) {
    uint32_t value = 0;
    if (count != sizeof(value)) return -1;
    memcpy(&value, buf, sizeof(value));
    switch (offset - kDoeBase) {
      case PCIE_DOE_RD_DATA_MBOX:
        // Any write to the Read Data Mailbox pops the DW that was just read.
        if (!response_.empty()) response_.pop_front();
        ++dws_read_;
        break;
      case PCIE_DOE_CTRL:
        if ((value & PCIE_DOE_CTRL_ABORT) != 0) {
          ++abort_count_;
          response_.clear();
          never_stops_ = false;
        }
        break;
      default:
        break;
    }
    return sizeof(value);
  }

  size_t dws_read() const { return dws_read_; }
  int abort_count() const { return abort_count_; }

 private:
  bool HasData() const { return never_stops_ || !response_.empty(); }

  static FakeDoeDevice* current_;

  const int fd_;
  std::deque<uint32_t> response_;
  bool never_stops_ = false;
  size_t dws_read_ = 0;
  int abort_count_ = 0;
};

FakeDoeDevice* FakeDoeDevice::current_ = nullptr;

}  // namespace

extern "C" {

ssize_t __wrap_pread(int fd, void* buf, size_t count, off_t offset) {
  FakeDoeDevice* device = FakeDoeDevice::ForFd(fd);
  if (device != nullptr) return device->Read(buf, count, offset);
  return __real_pread(fd, buf, count, offset);
}

ssize_t __wrap_pread64(int fd, void* buf, size_t count, off64_t offset) {
  FakeDoeDevice* device = FakeDoeDevice::ForFd(fd);
  if (device != nullptr) return device->Read(buf, count, offset);
  return __real_pread64(fd, buf, count, offset);
}

ssize_t __wrap_pwrite(int fd, const void* buf, size_t count, off_t offset) {
  FakeDoeDevice* device = FakeDoeDevice::ForFd(fd);
  if (device != nullptr) return device->Write(buf, count, offset);
  return __real_pwrite(fd, buf, count, offset);
}

ssize_t __wrap_pwrite64(int fd, const void* buf, size_t count,
                        off64_t offset) {
  FakeDoeDevice* device = FakeDoeDevice::ForFd(fd);
  if (device != nullptr) return device->Write(buf, count, offset);
  return __real_pwrite64(fd, buf, count, offset);
}

}  // extern "C"

namespace {

class DoeRecvBoundsTest : public ::testing::Test {
 protected:
  void SetUp() override {
    // A real descriptor, so its number cannot collide with any other open file.
    fd_ = open("/dev/null", O_RDWR);
    ASSERT_GE(fd_, 0);
    device_ = new FakeDoeDevice(fd_);

    conn_ = static_cast<spdm_conn_t*>(calloc(1, sizeof(spdm_conn_t)));
    ASSERT_NE(conn_, nullptr);
    conn_->m_doe_base_addr = kDoeBase;
    conn_->pdev.pdev = fd_;

    conn_->m_spdm_context = malloc(libspdm_get_context_size());
    ASSERT_NE(conn_->m_spdm_context, nullptr);
    libspdm_init_context(conn_->m_spdm_context);
    static_cast<libspdm_context_t*>(conn_->m_spdm_context)->conn = conn_;
  }

  void TearDown() override {
    if (conn_ != nullptr) {
      free(conn_->m_spdm_context);
      free(conn_);
    }
    delete device_;
    if (fd_ >= 0) {
      close(fd_);
    }
  }

  // Receives into the first `capacity` bytes of a buffer that is followed by
  // kGuardSize guard bytes. The whole buffer starts out as kCanaryByte.
  libspdm_return_t Receive(size_t capacity) {
    buf_.assign(capacity + kGuardSize, kCanaryByte);
    resp_size_ = capacity;
    void* resp_ptr = buf_.data();
    return spdm_device_receive_message_doe(conn_->m_spdm_context, &resp_size_,
                                           &resp_ptr, 0);
  }

  // Checks that the first `dw_count` DWs of the buffer hold the queued response
  // and that nothing after them was written.
  void ExpectResponseAndIntactGuard(size_t dw_count) {
    ASSERT_GE(buf_.size(), dw_count * sizeof(uint32_t));
    for (size_t i = 0; i < dw_count; ++i) {
      uint32_t dw = 0;
      memcpy(&dw, buf_.data() + i * sizeof(dw), sizeof(dw));
      ASSERT_EQ(dw, FakeDoeDevice::ResponseDw(i)) << "DW " << i;
    }
    std::vector<uint8_t> rest(buf_.begin() + dw_count * sizeof(uint32_t),
                              buf_.end());
    EXPECT_THAT(rest, Each(kCanaryByte));
  }

  int fd_ = -1;
  FakeDoeDevice* device_ = nullptr;
  spdm_conn_t* conn_ = nullptr;
  std::vector<uint8_t> buf_;
  size_t resp_size_ = 0;
};

// DOE discovery receives into a DOE_DISCOVERY_RESPONSE_MINE; a response of
// exactly that size must still be delivered.
TEST_F(DoeRecvBoundsTest, CopiesResponseThatExactlyFillsCallerBuffer) {
  const size_t capacity = sizeof(DOE_DISCOVERY_RESPONSE_MINE);
  const size_t response_dws = capacity / sizeof(uint32_t);
  device_->QueueResponse(response_dws);

  libspdm_return_t status = Receive(capacity);

  EXPECT_EQ(status, LIBSPDM_STATUS_SUCCESS);
  EXPECT_EQ(resp_size_, capacity);
  ExpectResponseAndIntactGuard(response_dws);
  EXPECT_EQ(device_->abort_count(), 0);
}

// *resp_size carries the capacity of *resp on input. A response that is one DW
// longer than that must be rejected without writing anything to the buffer.
TEST_F(DoeRecvBoundsTest, RejectsResponseOneDwLargerThanCallerBuffer) {
  const size_t capacity = sizeof(DOE_DISCOVERY_RESPONSE_MINE);
  const size_t capacity_dws = capacity / sizeof(uint32_t);
  device_->QueueResponse(capacity_dws + 1);

  libspdm_return_t status = Receive(capacity);

  EXPECT_EQ(status, LIBSPDM_STATUS_BUFFER_FULL);
  EXPECT_THAT(buf_, Each(kCanaryByte));
  EXPECT_EQ(device_->dws_read(), capacity_dws);
  EXPECT_EQ(device_->abort_count(), 1)
      << "the rest of the response is still queued in the mailbox";
}

// libspdm hands in a buffer of LIBSPDM_RECEIVER_BUFFER_SIZE bytes.
TEST_F(DoeRecvBoundsTest, CopiesResponseThatFillsLibspdmReceiverBuffer) {
  const size_t capacity = LIBSPDM_RECEIVER_BUFFER_SIZE;
  const size_t response_dws = capacity / sizeof(uint32_t);
  device_->QueueResponse(response_dws);

  libspdm_return_t status = Receive(capacity);

  EXPECT_EQ(status, LIBSPDM_STATUS_SUCCESS);
  EXPECT_EQ(resp_size_, response_dws * sizeof(uint32_t));
  ExpectResponseAndIntactGuard(response_dws);
  EXPECT_EQ(device_->abort_count(), 0);
}

TEST_F(DoeRecvBoundsTest, RejectsResponseLargerThanLibspdmReceiverBuffer) {
  const size_t capacity = LIBSPDM_RECEIVER_BUFFER_SIZE;
  const size_t capacity_dws = capacity / sizeof(uint32_t);
  device_->QueueResponse(capacity_dws + 1);

  libspdm_return_t status = Receive(capacity);

  EXPECT_EQ(status, LIBSPDM_STATUS_BUFFER_FULL);
  EXPECT_THAT(buf_, Each(kCanaryByte));
  EXPECT_EQ(device_->dws_read(), capacity_dws);
  EXPECT_EQ(device_->abort_count(), 1);
}

// With a caller buffer larger than the transport's own staging buffer, a
// device that never clears Data Object Ready must still be cut off.
TEST_F(DoeRecvBoundsTest, StopsReadingFromDeviceThatNeverStopsSending) {
  const size_t capacity = 1024 * 1024;
  device_->NeverStopSending();

  libspdm_return_t status = Receive(capacity);

  EXPECT_EQ(status, LIBSPDM_STATUS_BUFFER_FULL);
  EXPECT_THAT(buf_, Each(kCanaryByte));
  EXPECT_LT(device_->dws_read(), capacity / sizeof(uint32_t));
  EXPECT_EQ(device_->abort_count(), 1);
}

// A buffer that cannot hold even the two-DW DOE header is rejected before the
// mailbox is touched.
TEST_F(DoeRecvBoundsTest, RejectsCallerBufferSmallerThanDoeHeader) {
  device_->QueueResponse(2);

  libspdm_return_t status = Receive(sizeof(uint32_t));

  EXPECT_EQ(status, LIBSPDM_STATUS_BUFFER_TOO_SMALL);
  EXPECT_THAT(buf_, Each(kCanaryByte));
  EXPECT_EQ(device_->dws_read(), 0u);
  EXPECT_EQ(device_->abort_count(), 0);
}

TEST_F(DoeRecvBoundsTest, FailsWithoutWritingWhenDataObjectNeverReady) {
  libspdm_return_t status = Receive(64);

  EXPECT_EQ(status, LIBSPDM_STATUS_INVALID_STATE_PEER);
  EXPECT_THAT(buf_, Each(kCanaryByte));
}

TEST_F(DoeRecvBoundsTest, RejectsNullArguments) {
  device_->QueueResponse(2);

  uint32_t buf[16] = {};
  void* resp_ptr = buf;
  void* null_resp = nullptr;
  size_t resp_size = sizeof(buf);

  EXPECT_EQ(spdm_device_receive_message_doe(nullptr, &resp_size, &resp_ptr, 0),
            LIBSPDM_STATUS_INVALID_PARAMETER);
  EXPECT_EQ(spdm_device_receive_message_doe(conn_->m_spdm_context, nullptr,
                                            &resp_ptr, 0),
            LIBSPDM_STATUS_INVALID_PARAMETER);
  EXPECT_EQ(spdm_device_receive_message_doe(conn_->m_spdm_context, &resp_size,
                                            nullptr, 0),
            LIBSPDM_STATUS_INVALID_PARAMETER);
  EXPECT_EQ(spdm_device_receive_message_doe(conn_->m_spdm_context, &resp_size,
                                            &null_resp, 0),
            LIBSPDM_STATUS_INVALID_PARAMETER);
  EXPECT_EQ(device_->dws_read(), 0u);
}

}  // namespace
