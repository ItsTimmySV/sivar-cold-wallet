#include <cassert>
#include <cstdio>
#include <cstring>
#include <vector>
#include <string>

#include "sivar_multichain.h"

static int g_passed = 0;
#define CHECK(cond, msg) do { \
  if (!(cond)) { \
    fprintf(stderr, "FAIL: %s (%s:%d)\n", msg, __FILE__, __LINE__); \
    return 1; \
  } \
  g_passed++; \
} while (0)

// Helper: append big-endian integer
static void pushU16BE(std::vector<uint8_t>& v, uint16_t x) {
  v.push_back((uint8_t)(x >> 8));
  v.push_back((uint8_t)(x & 0xff));
}
static void pushU32BE(std::vector<uint8_t>& v, uint32_t x) {
  v.push_back((uint8_t)(x >> 24));
  v.push_back((uint8_t)(x >> 16));
  v.push_back((uint8_t)(x >> 8));
  v.push_back((uint8_t)(x & 0xff));
}
static void pushU64BE(std::vector<uint8_t>& v, uint64_t x) {
  for (int i = 7; i >= 0; i--) v.push_back((uint8_t)((x >> (i * 8)) & 0xff));
}

// Helper: minimal RLP encoder for constructing test EIP-1559 payloads
static std::vector<uint8_t> rlpBytes(const std::vector<uint8_t>& b) {
  std::vector<uint8_t> out;
  if (b.size() == 1 && b[0] < 0x80) {
    out.push_back(b[0]);
  } else if (b.size() <= 55) {
    out.push_back((uint8_t)(0x80 + b.size()));
    out.insert(out.end(), b.begin(), b.end());
  } else {
    std::vector<uint8_t> lb;
    size_t n = b.size();
    while (n > 0) { lb.insert(lb.begin(), (uint8_t)(n & 0xff)); n >>= 8; }
    out.push_back((uint8_t)(0xb7 + lb.size()));
    out.insert(out.end(), lb.begin(), lb.end());
    out.insert(out.end(), b.begin(), b.end());
  }
  return out;
}
static std::vector<uint8_t> rlpUint(uint64_t v) {
  if (v == 0) return rlpBytes({});
  std::vector<uint8_t> b;
  while (v > 0) { b.insert(b.begin(), (uint8_t)(v & 0xff)); v >>= 8; }
  return rlpBytes(b);
}
static std::vector<uint8_t> rlpList(const std::vector<std::vector<uint8_t>>& items) {
  std::vector<uint8_t> body;
  for (const auto& it : items) body.insert(body.end(), it.begin(), it.end());
  std::vector<uint8_t> out;
  if (body.size() <= 55) {
    out.push_back((uint8_t)(0xc0 + body.size()));
  } else {
    std::vector<uint8_t> lb;
    size_t n = body.size();
    while (n > 0) { lb.insert(lb.begin(), (uint8_t)(n & 0xff)); n >>= 8; }
    out.push_back((uint8_t)(0xf7 + lb.size()));
    out.insert(out.end(), lb.begin(), lb.end());
  }
  out.insert(out.end(), body.begin(), body.end());
  return out;
}

static std::vector<uint8_t> buildEip1559Tx(
    uint64_t chainId, uint64_t nonce, uint64_t maxPrio, uint64_t maxFee,
    uint64_t gasLimit, const std::vector<uint8_t>& to20, uint64_t value,
    const std::vector<uint8_t>& data) {
  std::vector<uint8_t> raw = { 0x02 };
  auto list = rlpList({
    rlpUint(chainId),
    rlpUint(nonce),
    rlpUint(maxPrio),
    rlpUint(maxFee),
    rlpUint(gasLimit),
    rlpBytes(to20),
    rlpUint(value),
    rlpBytes(data),
    rlpList({}) // empty access list
  });
  raw.insert(raw.end(), list.begin(), list.end());
  return raw;
}

static std::vector<uint8_t> buildXrpTx(
    uint16_t txType, uint32_t flags, uint32_t seq, uint32_t lastLedger,
    uint64_t feeDrops, bool hasDestTag, uint32_t destTag,
    const std::vector<uint8_t>& amountBytes,
    const std::vector<uint8_t>& limitBytes,
    const uint8_t acctId[20],
    const uint8_t* destId) {
  std::vector<uint8_t> out;
  // TransactionType (1, 2) = 0x12
  out.push_back(0x12); pushU16BE(out, txType);
  // Flags (2, 2) = 0x22
  out.push_back(0x22); pushU32BE(out, flags);
  // Sequence (2, 4) = 0x24
  out.push_back(0x24); pushU32BE(out, seq);
  // DestinationTag (2, 14) = 0x2E
  if (hasDestTag) { out.push_back(0x2E); pushU32BE(out, destTag); }
  // LastLedgerSequence (2, 27) = 0x20, 0x1B
  out.push_back(0x20); out.push_back(0x1B); pushU32BE(out, lastLedger);
  // Amount (6, 1) = 0x61
  if (!amountBytes.empty()) {
    out.push_back(0x61);
    out.insert(out.end(), amountBytes.begin(), amountBytes.end());
  }
  // LimitAmount (6, 3) = 0x63
  if (!limitBytes.empty()) {
    out.push_back(0x63);
    out.insert(out.end(), limitBytes.begin(), limitBytes.end());
  }
  // Fee (6, 8) = 0x68
  out.push_back(0x68); pushU64BE(out, (1ULL << 62) | feeDrops);
  // SigningPubKey (7, 3) = 0x73, len=33
  out.push_back(0x73); out.push_back(33);
  for (int i = 0; i < 33; i++) out.push_back(i == 0 ? 0x02 : (uint8_t)i);
  // Account (8, 1) = 0x81, len=20
  out.push_back(0x81); out.push_back(20);
  out.insert(out.end(), acctId, acctId + 20);
  // Destination (8, 3) = 0x83, len=20
  if (destId) {
    out.push_back(0x83); out.push_back(20);
    out.insert(out.end(), destId, destId + 20);
  }
  return out;
}

int main() {
  // =========================================================================
  // 1. EVM EIP-1559 PARSER + ANTI-BLIND-SIGNING TESTS
  // =========================================================================
  {
    std::vector<uint8_t> dst(20, 0x11);
    auto ethTx = buildEip1559Tx(1, 0, 1000000000ULL, 20000000000ULL, 21000, dst, 1000000000000000000ULL, {});
    SivarMC::ParsedEvmTx p;
    CHECK(SivarMC::parseEvmEip1559Unsigned(ethTx.data(), ethTx.size(), p, SivarMC::keccak256), "Valid native ETH EIP-1559 tx");
    CHECK(p.valid && !p.isErc20 && p.chainId == 1, "ETH metadata");
    CHECK(strcmp(p.assetSymbol, "ETH") == 0, "ETH symbol");

    // Official USDC on Base (0x833589fCD6eDb6E08f4c7C32D4f71b54bdA02913)
    uint8_t usdcBase[20];
    SivarMC::hexToBytes("833589fCD6eDb6E08f4c7C32D4f71b54bdA02913", usdcBase, 20);
    std::vector<uint8_t> calldata(68, 0);
    calldata[0] = 0xa9; calldata[1] = 0x05; calldata[2] = 0x9c; calldata[3] = 0xbb; // transfer(address,uint256)
    memcpy(calldata.data() + 4 + 12, dst.data(), 20);
    // 25.50 USDC = 25500000 (0x01851960)
    calldata[64] = 0x01; calldata[65] = 0x85; calldata[66] = 0x19; calldata[67] = 0x60;
    auto usdcTx = buildEip1559Tx(8453, 5, 1000000ULL, 50000000ULL, 65000,
                                 std::vector<uint8_t>(usdcBase, usdcBase + 20), 0, calldata);
    CHECK(SivarMC::parseEvmEip1559Unsigned(usdcTx.data(), usdcTx.size(), p, SivarMC::keccak256), "Valid Base USDC ERC-20 tx");
    CHECK(p.valid && p.isErc20 && strcmp(p.assetSymbol, "USDC") == 0, "Base USDC parsed");

    // Anti-blind-signing: arbitrary unknown contract call MUST be rejected
    std::vector<uint8_t> evilContract(20, 0xde);
    std::vector<uint8_t> evilData = { 0x09, 0x5e, 0xa7, 0xb3, 0x00, 0x01, 0x02, 0x03 }; // approve()
    auto evilTx = buildEip1559Tx(1, 0, 1000000000ULL, 20000000000ULL, 65000, evilContract, 0, evilData);
    CHECK(!SivarMC::parseEvmEip1559Unsigned(evilTx.data(), evilTx.size(), p, SivarMC::keccak256), "Reject unknown EVM contract call");

    // Wrong tx type (Legacy / 0x01) MUST be rejected
    ethTx[0] = 0x01;
    CHECK(!SivarMC::parseEvmEip1559Unsigned(ethTx.data(), ethTx.size(), p, SivarMC::keccak256), "Reject non-0x02 EVM tx");
  }

  // =========================================================================
  // 2. SOLANA PARSER + ED25519 + PDA VERIFICATION TESTS
  // =========================================================================
  {
    // Build minimal valid SystemProgram Transfer (0.5 SOL = 500,000,000 lamports)
    std::vector<uint8_t> msg;
    msg.push_back(1); // numRequiredSignatures
    msg.push_back(0); // numReadonlySignedAccounts
    msg.push_back(1); // numReadonlyUnsignedAccounts
    msg.push_back(3); // 3 account keys: [from, to, SystemProgram(all zeros)]
    for (int i = 0; i < 32; i++) msg.push_back(0x11); // from
    for (int i = 0; i < 32; i++) msg.push_back(0x22); // to
    for (int i = 0; i < 32; i++) msg.push_back(0x00); // SystemProgram
    for (int i = 0; i < 32; i++) msg.push_back(0xAA); // recentBlockhash
    msg.push_back(1); // 1 instruction
    msg.push_back(2); // programIdIndex = 2 (SystemProgram)
    msg.push_back(2); // 2 account indices
    msg.push_back(0); msg.push_back(1);
    msg.push_back(12); // data len = 12 (u32 LE type=2 + u64 LE lamports)
    msg.push_back(2); msg.push_back(0); msg.push_back(0); msg.push_back(0);
    uint64_t lamports = 500000000ULL;
    for (int i = 0; i < 8; i++) msg.push_back((uint8_t)((lamports >> (i * 8)) & 0xff));

    SivarMC::ParsedSolTx sp;
    CHECK(SivarMC::parseSolanaMessage(msg.data(), msg.size(), sp), "Valid native SOL transfer");
    CHECK(sp.valid && !sp.isSplToken && strcmp(sp.assetSymbol, "SOL") == 0, "SOL symbol");

    // Anti-blind-signing: unknown program ID MUST be rejected
    std::vector<uint8_t> badSol = msg;
    badSol[3 + 1 + 64] = 0xFF; // tamper SystemProgram to unknown program
    CHECK(!SivarMC::parseSolanaMessage(badSol.data(), badSol.size(), sp), "Reject unknown Solana program");

    // Ed25519 SLIP-0010 key derivation + deterministic sign sanity check
    uint8_t seed64[64];
    for (int i = 0; i < 64; i++) seed64[i] = (uint8_t)(i + 1);
    uint8_t priv32[32], pub32[32], sig64[64];
    SivarMC::deriveSolanaKeyFromBip39Seed(seed64, priv32);
    SivarMC::Ed25519::publicKeyFromSeed(priv32, pub32);
    SivarMC::Ed25519::signDetached(priv32, msg.data(), msg.size(), sig64);
    bool nonZeroSig = false;
    for (int i = 0; i < 64; i++) if (sig64[i] != 0) nonZeroSig = true;
    CHECK(nonZeroSig, "Ed25519 signature generated");

    char fpHex[9] = {0};
    SivarMC::computeWalletFingerprint("zpub6testfingerprint", fpHex);
    CHECK(strlen(fpHex) == 8, "Wallet fingerprint length");

    // PDA owner verification: forged ATA MUST fail
    uint8_t fakeAta[32] = { 0x99 };
    CHECK(!SivarMC::verifySolanaAtaOwner(pub32, pub32, 255, fakeAta), "Reject forged Solana ATA PDA");
  }

  // =========================================================================
  // 3. XRP LEDGER (XRP + RLUSD) CANONICAL PARSER + BASE58CHECK TESTS
  // =========================================================================
  {
    const uint8_t RLUSD_ISSUER[20] = {
      0xe5, 0xe9, 0x61, 0xc6, 0xa0, 0x25, 0xc9, 0x40, 0x4a, 0xa7,
      0xb6, 0x62, 0xdd, 0x1d, 0xf9, 0x75, 0xbe, 0x75, 0xd1, 0x3e
    };
    const uint8_t RLUSD_CUR[20] = {
      'R', 'L', 'U', 'S', 'D', 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0
    };

    char addrBuf[42] = {0};
    CHECK(SivarMC::encodeXrpBase58Check(0x00, RLUSD_ISSUER, addrBuf, sizeof(addrBuf)) == 34, "XRP Base58Check length");
    CHECK(strcmp(addrBuf, "rMxCKbEDwqr76QuheSUMdEGf4B9xJ8m5De") == 0, "XRP Base58Check matches official RLUSD issuer");

    uint8_t acct[20], dst[20];
    memset(acct, 0x33, 20);
    memset(dst, 0x44, 20);

    // 3a. Valid native XRP Payment (1.5 XRP = 1,500,000 drops) with DestinationTag = 4242
    std::vector<uint8_t> xrpAmt;
    pushU64BE(xrpAmt, (1ULL << 62) | 1500000ULL);
    auto txXrp = buildXrpTx(0, 0, 12, 99000100, 12, true, 4242, xrpAmt, {}, acct, dst);
    SivarMC::ParsedXrpTx xp;
    CHECK(SivarMC::parseXrpTx(txXrp.data(), txXrp.size(), xp), "Valid native XRP Payment");
    CHECK(xp.valid && !xp.isTrustSet && !xp.isRlusd && xp.hasDestTag && xp.destTag == 4242, "XRP Payment fields");
    CHECK(strcmp(xp.assetSymbol, "XRP") == 0 && strcmp(xp.amountStr, "1.5") == 0, "XRP amount formatting");

    // 3b. Valid official RLUSD Payment (0.006 RLUSD -> mainnet IOU bytes D3D550F7DCA70000)
    std::vector<uint8_t> rlusdAmt = { 0xD3, 0xD5, 0x50, 0xF7, 0xDC, 0xA7, 0x00, 0x00 };
    rlusdAmt.insert(rlusdAmt.end(), RLUSD_CUR, RLUSD_CUR + 20);
    rlusdAmt.insert(rlusdAmt.end(), RLUSD_ISSUER, RLUSD_ISSUER + 20);
    auto txRlusd = buildXrpTx(0, 0, 13, 99000100, 12, false, 0, rlusdAmt, {}, acct, dst);
    CHECK(SivarMC::parseXrpTx(txRlusd.data(), txRlusd.size(), xp), "Valid official RLUSD Payment");
    CHECK(xp.valid && !xp.isTrustSet && xp.isRlusd && !xp.hasDestTag, "RLUSD Payment metadata");
    CHECK(strcmp(xp.assetSymbol, "RLUSD") == 0 && strcmp(xp.amountStr, "0.006") == 0, "RLUSD 0.006 amount exact");

    // 3c. Valid official RLUSD TrustSet (Flags = 0x00020000 tfSetNoRipple)
    auto txTrust = buildXrpTx(20, 0x00020000UL, 14, 99000100, 12, false, 0, {}, rlusdAmt, acct, nullptr);
    CHECK(SivarMC::parseXrpTx(txTrust.data(), txTrust.size(), xp), "Valid official RLUSD TrustSet");
    CHECK(xp.valid && xp.isTrustSet && xp.isRlusd, "RLUSD TrustSet flags");

    // 3d. Anti-blind-signing: fake issuer MUST be rejected
    std::vector<uint8_t> fakeRlusd = rlusdAmt;
    fakeRlusd[28] ^= 0xFF;
    auto txFakeIss = buildXrpTx(0, 0, 15, 99000100, 12, false, 0, fakeRlusd, {}, acct, dst);
    CHECK(!SivarMC::parseXrpTx(txFakeIss.data(), txFakeIss.size(), xp), "Reject unauthorized RLUSD issuer");

    // 3e. Anti-blind-signing: non-zero Payment flags (e.g., tfPartialPayment 0x00020000) MUST be rejected
    auto txPartial = buildXrpTx(0, 0x00020000UL, 16, 99000100, 12, false, 0, xrpAmt, {}, acct, dst);
    CHECK(!SivarMC::parseXrpTx(txPartial.data(), txPartial.size(), xp), "Reject tfPartialPayment flag");

    // 3f. Signing digest ("STX\0" || rawTx) SHA-512 Half
    uint8_t digest32[32] = {0};
    SivarMC::xrpSignDigest512Half(txXrp.data(), txXrp.size(), digest32);
    bool nonZeroDig = false;
    for (int i = 0; i < 32; i++) if (digest32[i] != 0) nonZeroDig = true;
    CHECK(nonZeroDig, "XRPL SHA-512 Half signing digest");
  }

  printf("ALL %d SIVAR_MULTICHAIN PARSER & CRYPTO TESTS PASSED!\n", g_passed);
  return 0;
}
