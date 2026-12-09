#pragma once

#include "pqc/wire_models.hpp"

#include <string>
#include <vector>

namespace pqc::worker {

PostureVerdict classify_handshake(const HandshakeArtifact& artifact,
                                  const OqsValidationResult& oqs_val);

nlohmann::json build_cyclonedx_cbom(const std::string& batch_id,
                                    const std::vector<PostureVerdict>& verdicts);

}  // namespace pqc::worker
