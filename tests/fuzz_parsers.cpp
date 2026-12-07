#include <stddef.h>
#include <stdint.h>
#include "sivar_multichain.h"

extern "C" int LLVMFuzzerTestOneInput(const uint8_t* data, size_t size) {
  if (!data || size == 0) return 0;

  SivarMC::ParsedEvmTx evmOut;
  (void)SivarMC::parseEvmEip1559Unsigned(data, size, evmOut, SivarMC::keccak256);

  SivarMC::ParsedSolTx solOut;
  (void)SivarMC::parseSolanaMessage(data, size, solOut);

  SivarMC::ParsedXrpTx xrpOut;
  (void)SivarMC::parseXrpTx(data, size, xrpOut);

  if (size >= 97) {
    (void)SivarMC::verifySolanaAtaOwner(data, data + 32, data[64], data + 65);
  }
  return 0;
}
