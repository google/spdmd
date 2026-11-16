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

#include <gtest/gtest.h>
#include <stdint.h>
#include <stdlib.h>
#include <string.h>

#include <deque>
#include <vector>

extern "C" {
#include <spdm_conn.h>
#include <spdm_conn_internal.h>
}

namespace {

constexpr uint8_t kCanaryByte = 0xA5;

// In-memory fake SPDM 1.1 responder driven through libspdm's registered
// device_io callbacks (using real libspdm MCTP transport encode/decode and
// real libspdm_init_connection, libspdm_get_digest, libspdm_get_certificate).
struct FakeSpdmResponder {
  uint32_t negotiated_hash_algo = SPDM_ALGORITHMS_BASE_HASH_ALGO_TPM_ALG_SHA_384;
  uint8_t slot_mask = 0x01;
  std::vector<uint8_t> cert_chain_wire;
  bool return_spdm_error_on_get_cert = false;
  int fail_vca_attempts_remaining = 0;
  int vca_get_version_calls = 0;
  uint8_t last_requested_cert_slot = 0xFF;
  std::deque<std::vector<uint8_t>> pending_responses;

  void EnqueueMctpResponse(const std::vector<uint8_t>& spdm_payload) {
    std::vector<uint8_t> frame;
    frame.reserve(1 + spdm_payload.size());
    frame.push_back(MCTP_MSG_TYPE_SPDM);
    frame.insert(frame.end(), spdm_payload.begin(), spdm_payload.end());
    pending_responses.push_back(std::move(frame));
  }

  libspdm_return_t HandleRequest(const uint8_t* mctp_req, size_t mctp_req_len) {
    if (mctp_req == nullptr || mctp_req_len < 1 + sizeof(spdm_message_header_t) ||
        mctp_req[0] != MCTP_MSG_TYPE_SPDM) {
      return LIBSPDM_STATUS_INVALID_PARAMETER;
    }

    const auto* req_hdr =
        reinterpret_cast<const spdm_message_header_t*>(mctp_req + 1);

    switch (req_hdr->request_response_code) {
      case SPDM_GET_VERSION: {
        ++vca_get_version_calls;
        if (fail_vca_attempts_remaining > 0) {
          --fail_vca_attempts_remaining;
          spdm_error_response_t err = {};
          err.header.spdm_version = SPDM_MESSAGE_VERSION_10;
          err.header.request_response_code = SPDM_ERROR;
          err.header.param1 = SPDM_ERROR_CODE_UNSPECIFIED;
          EnqueueMctpResponse(std::vector<uint8_t>(
              reinterpret_cast<const uint8_t*>(&err),
              reinterpret_cast<const uint8_t*>(&err) + sizeof(err)));
          return LIBSPDM_STATUS_SUCCESS;
        }

        std::vector<uint8_t> rsp(sizeof(spdm_version_response_t) +
                                 sizeof(spdm_version_number_t));
        auto* ver = reinterpret_cast<spdm_version_response_t*>(rsp.data());
        ver->header.spdm_version = SPDM_MESSAGE_VERSION_10;
        ver->header.request_response_code = SPDM_VERSION;
        ver->version_number_entry_count = 1;
        auto* entry = reinterpret_cast<spdm_version_number_t*>(
            rsp.data() + sizeof(spdm_version_response_t));
        *entry = SPDM_MESSAGE_VERSION_11 << SPDM_VERSION_NUMBER_SHIFT_BIT;
        EnqueueMctpResponse(rsp);
        return LIBSPDM_STATUS_SUCCESS;
      }

      case SPDM_GET_CAPABILITIES: {
        const size_t rsp_len =
            sizeof(spdm_capabilities_response_t) - sizeof(uint32_t) * 2;
        std::vector<uint8_t> rsp(rsp_len, 0);
        auto* cap = reinterpret_cast<spdm_capabilities_response_t*>(rsp.data());
        cap->header.spdm_version = SPDM_MESSAGE_VERSION_11;
        cap->header.request_response_code = SPDM_CAPABILITIES;
        cap->ct_exponent = 0;
        cap->flags = SPDM_GET_CAPABILITIES_RESPONSE_FLAGS_CERT_CAP |
                     SPDM_GET_CAPABILITIES_RESPONSE_FLAGS_CHAL_CAP |
                     SPDM_GET_CAPABILITIES_RESPONSE_FLAGS_MEAS_CAP_SIG;
        EnqueueMctpResponse(rsp);
        return LIBSPDM_STATUS_SUCCESS;
      }

      case SPDM_NEGOTIATE_ALGORITHMS: {
        std::vector<uint8_t> rsp(sizeof(spdm_algorithms_response_t), 0);
        auto* alg = reinterpret_cast<spdm_algorithms_response_t*>(rsp.data());
        alg->header.spdm_version = SPDM_MESSAGE_VERSION_11;
        alg->header.request_response_code = SPDM_ALGORITHMS;
        alg->header.param1 = 0;
        alg->length = static_cast<uint16_t>(rsp.size());
        alg->measurement_specification_sel = SPDM_MEASUREMENT_SPECIFICATION_DMTF;
        alg->measurement_hash_algo =
            SPDM_ALGORITHMS_MEASUREMENT_HASH_ALGO_TPM_ALG_SHA_384;
        alg->base_asym_sel =
            SPDM_ALGORITHMS_BASE_ASYM_ALGO_TPM_ALG_ECDSA_ECC_NIST_P384;
        alg->base_hash_sel = negotiated_hash_algo;
        EnqueueMctpResponse(rsp);
        return LIBSPDM_STATUS_SUCCESS;
      }

      case SPDM_GET_DIGESTS: {
        const size_t hash_size = libspdm_get_hash_size(negotiated_hash_algo);
        size_t slot_count = 0;
        for (uint8_t bit = 0; bit < SPDM_MAX_SLOT_COUNT; ++bit) {
          if ((slot_mask & (1u << bit)) != 0) {
            ++slot_count;
          }
        }
        std::vector<uint8_t> rsp(
            sizeof(spdm_digest_response_t) + slot_count * hash_size, 0x11);
        auto* dig = reinterpret_cast<spdm_digest_response_t*>(rsp.data());
        dig->header.spdm_version = SPDM_MESSAGE_VERSION_11;
        dig->header.request_response_code = SPDM_DIGESTS;
        dig->header.param1 = 0;
        dig->header.param2 = slot_mask;
        EnqueueMctpResponse(rsp);
        return LIBSPDM_STATUS_SUCCESS;
      }

      case SPDM_GET_CERTIFICATE: {
        const auto* get_cert = reinterpret_cast<const spdm_get_certificate_request_t*>(
            mctp_req + 1);
        last_requested_cert_slot = get_cert->header.param1;

        if (return_spdm_error_on_get_cert) {
          spdm_error_response_t err = {};
          err.header.spdm_version = SPDM_MESSAGE_VERSION_11;
          err.header.request_response_code = SPDM_ERROR;
          err.header.param1 = SPDM_ERROR_CODE_UNSPECIFIED;
          EnqueueMctpResponse(std::vector<uint8_t>(
              reinterpret_cast<const uint8_t*>(&err),
              reinterpret_cast<const uint8_t*>(&err) + sizeof(err)));
          return LIBSPDM_STATUS_SUCCESS;
        }

        const uint16_t offset = get_cert->offset;
        if (offset >= cert_chain_wire.size()) {
          return LIBSPDM_STATUS_INVALID_STATE_PEER;
        }
        const size_t remaining_total = cert_chain_wire.size() - offset;
        const uint16_t portion = static_cast<uint16_t>(
            remaining_total < get_cert->length ? remaining_total
                                               : get_cert->length);
        const uint16_t remainder =
            static_cast<uint16_t>(remaining_total - portion);

        std::vector<uint8_t> rsp(sizeof(spdm_certificate_response_t) + portion,
                                 0);
        auto* cert_rsp =
            reinterpret_cast<spdm_certificate_response_t*>(rsp.data());
        cert_rsp->header.spdm_version = SPDM_MESSAGE_VERSION_11;
        cert_rsp->header.request_response_code = SPDM_CERTIFICATE;
        cert_rsp->header.param1 = get_cert->header.param1;
        cert_rsp->header.param2 = 0;
        cert_rsp->portion_length = portion;
        cert_rsp->remainder_length = remainder;
        memcpy(rsp.data() + sizeof(spdm_certificate_response_t),
               cert_chain_wire.data() + offset, portion);
        EnqueueMctpResponse(rsp);
        return LIBSPDM_STATUS_SUCCESS;
      }

      default:
        return LIBSPDM_STATUS_UNSUPPORTED_CAP;
    }
  }
};

FakeSpdmResponder* g_active_responder = nullptr;

extern "C" libspdm_return_t FakeSendMessage(void* /*spdm_context*/,
                                            size_t request_size,
                                            const void* request,
                                            uint64_t /*timeout*/) {
  if (g_active_responder == nullptr) {
    return LIBSPDM_STATUS_INVALID_STATE_LOCAL;
  }
  return g_active_responder->HandleRequest(
      static_cast<const uint8_t*>(request), request_size);
}

extern "C" libspdm_return_t FakeReceiveMessage(void* /*spdm_context*/,
                                               size_t* response_size,
                                               void** response,
                                               uint64_t /*timeout*/) {
  if (g_active_responder == nullptr ||
      g_active_responder->pending_responses.empty()) {
    return LIBSPDM_STATUS_RECEIVE_FAIL;
  }
  const std::vector<uint8_t> frame =
      std::move(g_active_responder->pending_responses.front());
  g_active_responder->pending_responses.pop_front();
  if (frame.size() > *response_size) {
    *response_size = frame.size();
    return LIBSPDM_STATUS_BUFFER_FULL;
  }
  memcpy(*response, frame.data(), frame.size());
  *response_size = frame.size();
  return LIBSPDM_STATUS_SUCCESS;
}

struct SpdmCertTestEnv {
  spdm_conn_t* conn = nullptr;
  FakeSpdmResponder responder;

  explicit SpdmCertTestEnv(
      uint32_t hash_algo = SPDM_ALGORITHMS_BASE_HASH_ALGO_TPM_ALG_SHA_384) {
    responder.negotiated_hash_algo = hash_algo;
    g_active_responder = &responder;

    conn = static_cast<spdm_conn_t*>(calloc(1, sizeof(spdm_conn_t)));
    if (conn == nullptr) {
      return;
    }

    preconfig_spdm_connection_for_mctp(conn, /*mctp_eid=*/8, /*mctp_nid=*/1);
    preconfig_spdm_connection_generic(conn, "SHA_384", "ECDSA_P384");
    conn->m_use_hash_algo = hash_algo;

    void* ctx = malloc(libspdm_get_context_size());
    conn->m_spdm_context = ctx;
    libspdm_init_context(ctx);
    static_cast<libspdm_context_t*>(ctx)->conn = conn;

    libspdm_register_device_io_func(ctx, FakeSendMessage, FakeReceiveMessage);
    libspdm_register_transport_layer_func(
        ctx, LIBSPDM_MAX_SPDM_MSG_SIZE, LIBSPDM_TRANSPORT_HEADER_SIZE,
        LIBSPDM_TRANSPORT_TAIL_SIZE, libspdm_transport_mctp_encode_message,
        libspdm_transport_mctp_decode_message);
    libspdm_register_device_buffer_func(
        ctx, LIBSPDM_SENDER_BUFFER_SIZE, LIBSPDM_RECEIVER_BUFFER_SIZE,
        spdm_device_acquire_sender_buffer, spdm_device_release_sender_buffer,
        spdm_device_acquire_receiver_buffer,
        spdm_device_release_receiver_buffer);

    const size_t scratch_size =
        libspdm_get_sizeof_required_scratch_buffer(ctx);
    conn->m_scratch_buffer = malloc(scratch_size);
    libspdm_set_scratch_buffer(ctx, conn->m_scratch_buffer, scratch_size);
    static_cast<libspdm_context_t*>(ctx)->callback_clone_l1l2_with_sig =
        clone_l1l2_with_sig;

    libspdm_data_parameter_t parameter = {};
    parameter.location = LIBSPDM_DATA_LOCATION_LOCAL;

    spdm_version_number_t spdm_version =
        conn->m_use_version << SPDM_VERSION_NUMBER_SHIFT_BIT;
    libspdm_set_data(ctx, LIBSPDM_DATA_SPDM_VERSION, &parameter, &spdm_version,
                     sizeof(spdm_version));

    uint8_t ct_exponent = 0;
    libspdm_set_data(ctx, LIBSPDM_DATA_CAPABILITY_CT_EXPONENT, &parameter,
                     &ct_exponent, sizeof(ct_exponent));
    uint32_t cap_flags = conn->m_use_requester_capability_flags;
    libspdm_set_data(ctx, LIBSPDM_DATA_CAPABILITY_FLAGS, &parameter, &cap_flags,
                     sizeof(cap_flags));
    uint8_t retry_times = 0;
    libspdm_set_data(ctx, LIBSPDM_DATA_REQUEST_RETRY_TIMES, &parameter,
                     &retry_times, sizeof(retry_times));

    uint8_t meas_spec = conn->m_support_measurement_spec;
    libspdm_set_data(ctx, LIBSPDM_DATA_MEASUREMENT_SPEC, &parameter, &meas_spec,
                     sizeof(meas_spec));
    uint32_t asym_algo = conn->m_support_asym_algo;
    libspdm_set_data(ctx, LIBSPDM_DATA_BASE_ASYM_ALGO, &parameter, &asym_algo,
                     sizeof(asym_algo));
    uint32_t sup_hash_algo = conn->m_support_hash_algo;
    libspdm_set_data(ctx, LIBSPDM_DATA_BASE_HASH_ALGO, &parameter,
                     &sup_hash_algo, sizeof(sup_hash_algo));

    conn->is_connected = true;
  }

  ~SpdmCertTestEnv() {
    g_active_responder = nullptr;
    if (conn != nullptr) {
      if (conn->m_spdm_context != nullptr) {
        libspdm_deinit_context(conn->m_spdm_context);
        free(conn->m_spdm_context);
      }
      free(conn->m_scratch_buffer);
      free(conn);
    }
  }

  SpdmCertTestEnv(const SpdmCertTestEnv&) = delete;
  SpdmCertTestEnv& operator=(const SpdmCertTestEnv&) = delete;
};

// Regression test for b/583879178: a 2-byte malformed cert chain yields
// LIBSPDM_STATUS_VERIF_FAIL (which spdm_cma_get_certificate ignores), and must
// not underflow cert_chain_size - 4 - hash_size in memcpy().
TEST(SpdmCertWrapperTest, RejectsTwoByteCertChainWithoutSizeTUnderflow) {
  SpdmCertTestEnv env(SPDM_ALGORITHMS_BASE_HASH_ALGO_TPM_ALG_SHA_384);
  env.responder.cert_chain_wire = {0x02, 0x00};

  std::vector<uint8_t> cert_buf(LIBSPDM_MAX_CERT_CHAIN_SIZE, kCanaryByte);
  size_t cert_len = 0xDEADBEEF;

  libspdm_return_t status = spdm_cma_get_certificate(
      env.conn, cert_buf.data(), cert_buf.size(), &cert_len);

  EXPECT_EQ(status, LIBSPDM_STATUS_INVALID_PARAMETER);
  EXPECT_EQ(cert_buf[0], kCanaryByte);
}

// Off-by-one boundary: 4 + hash_size - 1 bytes (51 bytes for SHA-384) is still
// one byte short of the SPDM cert-chain header and must be rejected.
TEST(SpdmCertWrapperTest, RejectsCertChainOneByteShorterThanHeader) {
  SpdmCertTestEnv env(SPDM_ALGORITHMS_BASE_HASH_ALGO_TPM_ALG_SHA_384);
  const size_t header_minus_one = 4 + 48 - 1;
  env.responder.cert_chain_wire.assign(header_minus_one, 0x22);

  std::vector<uint8_t> cert_buf(LIBSPDM_MAX_CERT_CHAIN_SIZE, kCanaryByte);
  size_t cert_len = 999;

  libspdm_return_t status = spdm_cma_get_certificate(
      env.conn, cert_buf.data(), cert_buf.size(), &cert_len);

  EXPECT_EQ(status, LIBSPDM_STATUS_INVALID_PARAMETER);
  EXPECT_EQ(cert_buf[0], kCanaryByte);
}

// Exact header boundary: 4 + hash_size bytes (52 bytes for SHA-384) contains
// zero DER payload bytes and must not underflow or touch cert_buf.
TEST(SpdmCertWrapperTest, HandlesHeaderOnlyCertChainWithoutUnderflow) {
  SpdmCertTestEnv env(SPDM_ALGORITHMS_BASE_HASH_ALGO_TPM_ALG_SHA_384);
  const size_t header_only_size = 4 + 48;
  env.responder.cert_chain_wire.assign(header_only_size, 0x33);
  env.responder.cert_chain_wire[0] = static_cast<uint8_t>(header_only_size);
  env.responder.cert_chain_wire[1] = 0x00;

  std::vector<uint8_t> cert_buf(LIBSPDM_MAX_CERT_CHAIN_SIZE, kCanaryByte);
  size_t cert_len = 999;

  libspdm_return_t status = spdm_cma_get_certificate(
      env.conn, cert_buf.data(), cert_buf.size(), &cert_len);

  EXPECT_EQ(status, LIBSPDM_STATUS_SUCCESS);
  EXPECT_EQ(cert_len, 0u);
  EXPECT_EQ(cert_buf[0], kCanaryByte);
}

// Verifies the intended VERIF_FAIL forwarding path: when a responder returns a
// chain >= 4 + hash_size whose X.509 signature/format fails local verification,
// spdm_cma_get_certificate strips the 4 + hash_size header and copies only the
// DER certificate payload.
TEST(SpdmCertWrapperTest, StripsHeaderAndExtractsDerPayloadForSha384AndSha256) {
  for (uint32_t hash_algo :
       {static_cast<uint32_t>(SPDM_ALGORITHMS_BASE_HASH_ALGO_TPM_ALG_SHA_384),
        static_cast<uint32_t>(
            SPDM_ALGORITHMS_BASE_HASH_ALGO_TPM_ALG_SHA_256)}) {
    SpdmCertTestEnv env(hash_algo);
    env.responder.slot_mask = 0x05;  // Slots 0 and 2 populated; slot 2 selected

    const size_t hash_size = libspdm_get_hash_size(hash_algo);
    const std::vector<uint8_t> expected_der = {0x30, 0x82, 0x01, 0x0A,
                                               0xDE, 0xAD, 0xBE, 0xEF};
    const uint16_t total_len =
        static_cast<uint16_t>(4 + hash_size + expected_der.size());

    env.responder.cert_chain_wire.resize(total_len, 0);
    env.responder.cert_chain_wire[0] = static_cast<uint8_t>(total_len & 0xFF);
    env.responder.cert_chain_wire[1] =
        static_cast<uint8_t>((total_len >> 8) & 0xFF);
    memset(env.responder.cert_chain_wire.data() + 4, 0x77, hash_size);
    memcpy(env.responder.cert_chain_wire.data() + 4 + hash_size,
           expected_der.data(), expected_der.size());

    std::vector<uint8_t> cert_buf(LIBSPDM_MAX_CERT_CHAIN_SIZE, kCanaryByte);
    size_t cert_len = 0;

    libspdm_return_t status = spdm_cma_get_certificate(
        env.conn, cert_buf.data(), cert_buf.size(), &cert_len);

    ASSERT_EQ(status, LIBSPDM_STATUS_SUCCESS) << "hash_size=" << hash_size;
    EXPECT_EQ(env.responder.last_requested_cert_slot, 2u);
    ASSERT_EQ(cert_len, expected_der.size());
    EXPECT_EQ(memcmp(cert_buf.data(), expected_der.data(), expected_der.size()),
              0);
    EXPECT_EQ(cert_buf[expected_der.size()], kCanaryByte);
  }
}

TEST(SpdmCertWrapperTest, RejectsUndersizedOutputBufferAndNullParameters) {
  SpdmCertTestEnv env(SPDM_ALGORITHMS_BASE_HASH_ALGO_TPM_ALG_SHA_384);
  env.responder.cert_chain_wire.assign(4 + 48 + 32, 0x44);

  std::vector<uint8_t> small_buf(64, kCanaryByte);
  size_t cert_len = 0;

  EXPECT_EQ(spdm_cma_get_certificate(env.conn, small_buf.data(),
                                     small_buf.size(), &cert_len),
            LIBSPDM_STATUS_INVALID_PARAMETER);
  EXPECT_EQ(small_buf[0], kCanaryByte);

  EXPECT_EQ(
      spdm_cma_get_certificate(nullptr, small_buf.data(), small_buf.size(),
                               &cert_len),
      LIBSPDM_STATUS_INVALID_PARAMETER);
  EXPECT_EQ(spdm_cma_get_certificate(env.conn, nullptr, small_buf.size(),
                                     &cert_len),
            LIBSPDM_STATUS_INVALID_PARAMETER);
  EXPECT_EQ(spdm_cma_get_certificate(env.conn, small_buf.data(), 0, &cert_len),
            LIBSPDM_STATUS_INVALID_PARAMETER);
  EXPECT_EQ(spdm_cma_get_certificate(env.conn, small_buf.data(),
                                     small_buf.size(), nullptr),
            LIBSPDM_STATUS_INVALID_PARAMETER);
}

TEST(SpdmCertWrapperTest, PropagatesNonVerificationGetCertificateError) {
  SpdmCertTestEnv env(SPDM_ALGORITHMS_BASE_HASH_ALGO_TPM_ALG_SHA_384);
  env.responder.return_spdm_error_on_get_cert = true;

  std::vector<uint8_t> cert_buf(LIBSPDM_MAX_CERT_CHAIN_SIZE, kCanaryByte);
  size_t cert_len = 0;

  libspdm_return_t status = spdm_cma_get_certificate(
      env.conn, cert_buf.data(), cert_buf.size(), &cert_len);

  EXPECT_TRUE(LIBSPDM_STATUS_IS_ERROR(status));
  EXPECT_EQ(cert_buf[0], kCanaryByte);
}

// Verifies spdm_do_vca() deterministic retry behavior when transient VCA
// errors occur and bounded failure after SPDM_INIT_MAX_CONN_RETRY_TIMES.
TEST(SpdmCertWrapperTest, SpdmDoVcaRetriesDeterministically) {
  {
    SpdmCertTestEnv env(SPDM_ALGORITHMS_BASE_HASH_ALGO_TPM_ALG_SHA_384);
    env.responder.fail_vca_attempts_remaining = 2;
    EXPECT_EQ(spdm_do_vca(env.conn), LIBSPDM_STATUS_SUCCESS);
    EXPECT_EQ(env.responder.vca_get_version_calls, 3);
  }
  {
    SpdmCertTestEnv env(SPDM_ALGORITHMS_BASE_HASH_ALGO_TPM_ALG_SHA_384);
    env.responder.fail_vca_attempts_remaining = 100;
    EXPECT_TRUE(LIBSPDM_STATUS_IS_ERROR(spdm_do_vca(env.conn)));
    EXPECT_EQ(env.responder.vca_get_version_calls,
              SPDM_INIT_MAX_CONN_RETRY_TIMES + 1);
  }
}

}  // namespace
