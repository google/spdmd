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

#include <errno.h>
#include <gtest/gtest.h>
#include <stdint.h>
#include <stdlib.h>
#include <string.h>
#include <sys/socket.h>
#include <unistd.h>

#include <memory>
#include <vector>

extern "C" {
#include <spdm_conn.h>
#include <spdm_conn_internal.h>
#include <mctp_transport.h>
}

namespace {

constexpr uint64_t kShortTimeoutUs = 5000;
constexpr uint64_t kDefaultTimeoutUs = 100000;
constexpr uint8_t kCanaryByte = 0x5A;

// Holds a connected AF_UNIX datagram socketpair plus initialized spdm_conn_t
// and libspdm_context_t so spdm_device_receive_message_mctp() exercises real
// kernel setsockopt(), recv(MSG_PEEK | MSG_TRUNC), and recvfrom(MSG_TRUNC).
struct MctpTestHarness {
  spdm_conn_t* conn = nullptr;
  int peer_fd = -1;

  MctpTestHarness() {
    int fds[2] = {-1, -1};
    if (socketpair(AF_UNIX, SOCK_DGRAM, 0, fds) != 0) {
      return;
    }

    // Ensure socket buffers can hold datagrams larger than
    // LIBSPDM_MAX_SPDM_MSG_SIZE (0x1200).
    int buf_size = 65536;
    setsockopt(fds[0], SOL_SOCKET, SO_RCVBUF, &buf_size, sizeof(buf_size));
    setsockopt(fds[1], SOL_SOCKET, SO_SNDBUF, &buf_size, sizeof(buf_size));

    conn = static_cast<spdm_conn_t*>(calloc(1, sizeof(spdm_conn_t)));
    if (conn == nullptr) {
      close(fds[0]);
      close(fds[1]);
      return;
    }

    conn->m_spdm_context = malloc(libspdm_get_context_size());
    if (conn->m_spdm_context == nullptr) {
      free(conn);
      conn = nullptr;
      close(fds[0]);
      close(fds[1]);
      return;
    }

    libspdm_init_context(conn->m_spdm_context);
    static_cast<libspdm_context_t*>(conn->m_spdm_context)->conn = conn;
    conn->m_use_transport_layer = TRANSPORT_TYPE_MCTP;
    conn->mctp_socket = fds[0];
    peer_fd = fds[1];
  }

  ~MctpTestHarness() {
    if (peer_fd >= 0) {
      close(peer_fd);
    }
    if (conn != nullptr) {
      if (conn->mctp_socket >= 0) {
        close(conn->mctp_socket);
      }
      free(conn->m_spdm_context);
      free(conn);
    }
  }

  MctpTestHarness(const MctpTestHarness&) = delete;
  MctpTestHarness& operator=(const MctpTestHarness&) = delete;
};

// Regression test for b/583872849: recv_buf is LIBSPDM_MAX_SPDM_MSG_SIZE bytes
// and reserves recv_buf[0] for MCTP_MSG_TYPE_SPDM, so a peer datagram of
// exactly LIBSPDM_MAX_SPDM_MSG_SIZE bytes must be rejected rather than writing
// one byte past recv_buf on the stack.
TEST(MctpTransportTest, ReceiveRejectsExactMaxSpdmMsgSizeDatagram) {
  MctpTestHarness harness;
  ASSERT_NE(harness.conn, nullptr);

  std::vector<uint8_t> dgram(LIBSPDM_MAX_SPDM_MSG_SIZE, 0x41);
  ASSERT_EQ(send(harness.peer_fd, dgram.data(), dgram.size(), 0),
            static_cast<ssize_t>(dgram.size()));

  std::vector<uint8_t> resp_buf(LIBSPDM_RECEIVER_BUFFER_SIZE, kCanaryByte);
  void* resp_ptr = resp_buf.data();
  size_t resp_size = resp_buf.size();

  libspdm_return_t status = spdm_device_receive_message_mctp(
      harness.conn->m_spdm_context, &resp_size, &resp_ptr, kDefaultTimeoutUs);

  EXPECT_EQ(status, LIBSPDM_STATUS_BUSY_PEER);
  EXPECT_EQ(resp_buf[0], kCanaryByte);
}

TEST(MctpTransportTest, ReceiveRejectsOversizedDatagram) {
  MctpTestHarness harness;
  ASSERT_NE(harness.conn, nullptr);

  std::vector<uint8_t> dgram(LIBSPDM_MAX_SPDM_MSG_SIZE + 64, 0x42);
  ASSERT_EQ(send(harness.peer_fd, dgram.data(), dgram.size(), 0),
            static_cast<ssize_t>(dgram.size()));

  std::vector<uint8_t> resp_buf(LIBSPDM_RECEIVER_BUFFER_SIZE, kCanaryByte);
  void* resp_ptr = resp_buf.data();
  size_t resp_size = resp_buf.size();

  libspdm_return_t status = spdm_device_receive_message_mctp(
      harness.conn->m_spdm_context, &resp_size, &resp_ptr, kDefaultTimeoutUs);

  EXPECT_EQ(status, LIBSPDM_STATUS_BUSY_PEER);
  EXPECT_EQ(resp_buf[0], kCanaryByte);
}

// Maximum valid payload size is LIBSPDM_MAX_SPDM_MSG_SIZE - 1 bytes, producing
// a LIBSPDM_MAX_SPDM_MSG_SIZE-byte output buffer after prepending TYPE.
TEST(MctpTransportTest, ReceiveAcceptsMaxValidPayloadBoundary) {
  MctpTestHarness harness;
  ASSERT_NE(harness.conn, nullptr);

  constexpr size_t kMaxPayloadSize = LIBSPDM_MAX_SPDM_MSG_SIZE - 1;
  std::vector<uint8_t> dgram(kMaxPayloadSize);
  for (size_t i = 0; i < kMaxPayloadSize; ++i) {
    dgram[i] = static_cast<uint8_t>((i * 7 + 3) & 0xFF);
  }
  ASSERT_EQ(send(harness.peer_fd, dgram.data(), dgram.size(), 0),
            static_cast<ssize_t>(dgram.size()));

  std::vector<uint8_t> resp_buf(LIBSPDM_RECEIVER_BUFFER_SIZE, kCanaryByte);
  void* resp_ptr = resp_buf.data();
  size_t resp_size = resp_buf.size();

  libspdm_return_t status = spdm_device_receive_message_mctp(
      harness.conn->m_spdm_context, &resp_size, &resp_ptr, kDefaultTimeoutUs);

  ASSERT_EQ(status, LIBSPDM_STATUS_SUCCESS);
  ASSERT_EQ(resp_size, static_cast<size_t>(LIBSPDM_MAX_SPDM_MSG_SIZE));
  EXPECT_EQ(resp_buf[0], MCTP_MSG_TYPE_SPDM);
  EXPECT_EQ(memcmp(&resp_buf[1], dgram.data(), kMaxPayloadSize), 0);
  EXPECT_EQ(resp_buf[LIBSPDM_MAX_SPDM_MSG_SIZE], kCanaryByte);
}

TEST(MctpTransportTest, ReceivePrependsMctpTypeForNormalSpdmPayload) {
  MctpTestHarness harness;
  ASSERT_NE(harness.conn, nullptr);

  const std::vector<uint8_t> dgram = {0x11, 0x04, 0x00, 0x00, 0x00, 0x01,
                                      0x00, 0x11};
  ASSERT_EQ(send(harness.peer_fd, dgram.data(), dgram.size(), 0),
            static_cast<ssize_t>(dgram.size()));

  std::vector<uint8_t> resp_buf(64, kCanaryByte);
  void* resp_ptr = resp_buf.data();
  size_t resp_size = resp_buf.size();

  libspdm_return_t status = spdm_device_receive_message_mctp(
      harness.conn->m_spdm_context, &resp_size, &resp_ptr, kDefaultTimeoutUs);

  ASSERT_EQ(status, LIBSPDM_STATUS_SUCCESS);
  ASSERT_EQ(resp_size, dgram.size() + 1);
  EXPECT_EQ(resp_buf[0], MCTP_MSG_TYPE_SPDM);
  EXPECT_EQ(memcmp(&resp_buf[1], dgram.data(), dgram.size()), 0);
  EXPECT_EQ(resp_buf[resp_size], kCanaryByte);
}

TEST(MctpTransportTest, ReceiveRejectsUndersizedCallerBuffer) {
  MctpTestHarness harness;
  ASSERT_NE(harness.conn, nullptr);

  const std::vector<uint8_t> dgram(32, 0xAB);
  ASSERT_EQ(send(harness.peer_fd, dgram.data(), dgram.size(), 0),
            static_cast<ssize_t>(dgram.size()));

  std::vector<uint8_t> small_buf(16, kCanaryByte);
  void* resp_ptr = small_buf.data();
  size_t resp_size = small_buf.size();

  libspdm_return_t status = spdm_device_receive_message_mctp(
      harness.conn->m_spdm_context, &resp_size, &resp_ptr, kDefaultTimeoutUs);

  EXPECT_EQ(status, LIBSPDM_STATUS_BUFFER_FULL);
  EXPECT_EQ(resp_size, dgram.size() + 1);
  EXPECT_EQ(small_buf[0], kCanaryByte);
}

TEST(MctpTransportTest, ReceiveTimesOutWhenSocketEmpty) {
  MctpTestHarness harness;
  ASSERT_NE(harness.conn, nullptr);

  std::vector<uint8_t> resp_buf(64, kCanaryByte);
  void* resp_ptr = resp_buf.data();
  size_t resp_size = resp_buf.size();

  libspdm_return_t status = spdm_device_receive_message_mctp(
      harness.conn->m_spdm_context, &resp_size, &resp_ptr, kShortTimeoutUs);

  EXPECT_EQ(status, LIBSPDM_STATUS_BUSY_PEER);
}

TEST(MctpTransportTest, ReceiveRejectsNullAndInvalidSocketInputs) {
  MctpTestHarness harness;
  ASSERT_NE(harness.conn, nullptr);

  uint8_t buf[32] = {};
  void* resp_ptr = buf;
  void* null_inner = nullptr;
  size_t resp_size = sizeof(buf);

  EXPECT_EQ(spdm_device_receive_message_mctp(nullptr, &resp_size, &resp_ptr,
                                             kShortTimeoutUs),
            LIBSPDM_STATUS_INVALID_PARAMETER);
  EXPECT_EQ(spdm_device_receive_message_mctp(harness.conn->m_spdm_context,
                                             nullptr, &resp_ptr,
                                             kShortTimeoutUs),
            LIBSPDM_STATUS_INVALID_PARAMETER);
  EXPECT_EQ(spdm_device_receive_message_mctp(harness.conn->m_spdm_context,
                                             &resp_size, nullptr,
                                             kShortTimeoutUs),
            LIBSPDM_STATUS_INVALID_PARAMETER);
  EXPECT_EQ(spdm_device_receive_message_mctp(harness.conn->m_spdm_context,
                                             &resp_size, &null_inner,
                                             kShortTimeoutUs),
            LIBSPDM_STATUS_INVALID_PARAMETER);

  close(harness.conn->mctp_socket);
  harness.conn->mctp_socket = -1;
  EXPECT_EQ(spdm_device_receive_message_mctp(harness.conn->m_spdm_context,
                                             &resp_size, &resp_ptr,
                                             kShortTimeoutUs),
            LIBSPDM_STATUS_INVALID_PARAMETER);
}

TEST(MctpTransportTest, SendRejectsEmptyNullAndOversizedRequests) {
  MctpTestHarness harness;
  ASSERT_NE(harness.conn, nullptr);

  const uint8_t valid_req[8] = {MCTP_MSG_TYPE_SPDM, 0x10, 0x84, 0x00};

  EXPECT_EQ(spdm_device_send_message_mctp(nullptr, sizeof(valid_req), valid_req,
                                          kShortTimeoutUs),
            LIBSPDM_STATUS_INVALID_PARAMETER);
  EXPECT_EQ(spdm_device_send_message_mctp(harness.conn->m_spdm_context,
                                          sizeof(valid_req), nullptr,
                                          kShortTimeoutUs),
            LIBSPDM_STATUS_INVALID_PARAMETER);
  EXPECT_EQ(spdm_device_send_message_mctp(harness.conn->m_spdm_context, 0,
                                          valid_req, kShortTimeoutUs),
            LIBSPDM_STATUS_INVALID_PARAMETER);
  EXPECT_EQ(spdm_device_send_message_mctp(harness.conn->m_spdm_context,
                                          LIBSPDM_SENDER_BUFFER_SIZE + 1,
                                          valid_req, kShortTimeoutUs),
            LIBSPDM_STATUS_INVALID_PARAMETER);
}

}  // namespace
