#!/usr/bin/env python3
"""
ios27/verify_profile.py — 离线验证 lara-f2 签名 offsets profile 的镜像测试。

这是 `AppDump/kexploit/ios27/ios27profile.swift` 的 Python 等价实现，用于在没有
iOS 27 真机 / 无法编译 Swift 的环境下验证“profile 加载与验签”这段逻辑：

  1. 纯 Python Ed25519 验签（不依赖第三方库；先跑 RFC 8032 测试向量自检）
  2. canonical-json 与 ios-offsets-db / lara 的规则对齐（键排序、无空格、UTF-8）
  3. 从 https://lara-f2.pages.dev 拉取真实 profile 做正例测试
  4. 负例：篡改 profile / sha256 / 签名 / machine / build / kernel_uuid 必须拒绝
  5. payload 结构校验（completeness 68/68、va_layout 39/42-bit、slide_pin、
     slide_leak、ane_template、static_kernel_base 区间）

用法：
    python3 scripts/ios27/verify_profile.py                 # 联网拉取并测试
    python3 scripts/ios27/verify_profile.py --fixtures DIR  # 使用/写入本地缓存
    python3 scripts/ios27/verify_profile.py --offline       # 只用 fixtures
退出码 0 = 全部通过。
"""

import argparse
import hashlib
import json
import os
import sys
import urllib.request

# ─────────────────────────────────────────────────────────────────────────────
# 与 lara-f2 `lara/kexploit/offsets_pubkey.h` 一致的 Ed25519 公钥
# ─────────────────────────────────────────────────────────────────────────────
PUBKEY_HEX = (
    "1b8f2cc3a0cb59266fd90c279c054e6a236b19f8ab40c36c2e5fd1321cd476f5"
)
PUBKEY = bytes.fromhex(PUBKEY_HEX)
PUBKEY_FPR = "343b81c8997b11a1"
WORKER = "https://lara-f2.pages.dev"
MIN_LARA_OFFSETS = 68

# 覆盖不同 VA 布局 / ANE 家族 / 版本的样本（machine, build）
SAMPLES = [
    ("iPhone17,5", "24B156"),   # 参考机，39-bit classic, subtype 9
    ("iPhone12,1", "24B156"),   # iPhone 11, 39-bit classic, subtype 3
    ("iPhone12,8", "24A446"),   # SE2 27.0.1
    ("iPhone18,1", "24A446"),   # A19 / MIE, 42-bit wide, subtype 10
    ("iPhone19,2", "24A446"),   # 42-bit wide, subtype 11
    ("iPad17,1", "24B156"),     # 宽 VA iPad
]

# ─────────────────────────────────────────────────────────────────────────────
# 纯 Python Ed25519 验签（RFC 8032）
# ─────────────────────────────────────────────────────────────────────────────
Q = 2 ** 255 - 19
L = 2 ** 252 + 27742317777372353535851937790883648493
_D = -121665 * pow(121666, Q - 2, Q) % Q
_I = pow(2, (Q - 1) // 4, Q)


def _xrecover(y):
    xx = (y * y - 1) * pow(_D * y * y + 1, Q - 2, Q) % Q
    x = pow(xx, (Q + 3) // 8, Q)
    if (x * x - xx) % Q != 0:
        x = (x * _I) % Q
    if x % 2 != 0:
        x = Q - x
    return x


_By = 4 * pow(5, Q - 2, Q) % Q
_B = (_xrecover(_By), _By)


def _edwards(P, R):
    x1, y1 = P
    x2, y2 = R
    den = pow(1 + _D * x1 * x2 * y1 * y2, Q - 2, Q)
    den2 = pow(1 - _D * x1 * x2 * y1 * y2, Q - 2, Q)
    x3 = (x1 * y2 + x2 * y1) * den % Q
    y3 = (y1 * y2 + x1 * x2) * den2 % Q
    return (x3, y3)


def _scalarmult(P, e):
    R = (0, 1)
    while e > 0:
        if e & 1:
            R = _edwards(R, P)
        P = _edwards(P, P)
        e >>= 1
    return R


def _encodepoint(P):
    x, y = P
    v = y | ((x & 1) << 255)
    return v.to_bytes(32, "little")


def _decodepoint(s):
    if len(s) != 32:
        raise ValueError("bad point length")
    v = int.from_bytes(s, "little")
    sign = (v >> 255) & 1
    y = v & ((1 << 255) - 1)
    if y >= Q:
        raise ValueError("y >= q")
    x = _xrecover(y)
    if (-x * x + y * y - 1 - _D * x * x * y * y) % Q != 0:
        raise ValueError("not on curve")
    if (x & 1) != sign:
        x = Q - x
    return (x, y)


def ed25519_verify(pub: bytes, msg: bytes, sig: bytes) -> bool:
    if len(pub) != 32 or len(sig) != 64:
        return False
    R = sig[:32]
    S = int.from_bytes(sig[32:], "little")
    if S >= L:
        return False
    try:
        A = _decodepoint(pub)
        Rp = _decodepoint(R)
    except ValueError:
        return False
    h = int.from_bytes(hashlib.sha512(R + pub + msg).digest(), "little") % L
    lhs = _scalarmult(_B, S)
    rhs = _edwards(Rp, _scalarmult(A, h))
    return _encodepoint(lhs) == _encodepoint(rhs)


def selftest_ed25519():
    # RFC 8032 §7.1 TEST 1 (empty message)
    pub = bytes.fromhex(
        "d75a980182b10ab7d54bfed3c964073a0ee172f3daa62325af021a68f707511a")
    sig = bytes.fromhex(
        "e5564300c360ac729086e2cc806e828a84877f1eb8e5d974d873e06522490155"
        "5fb8821590a33bacc61e39701cf9b46bd25bf5f0595bbe24655141438e7a100b")
    assert ed25519_verify(pub, b"", sig), "RFC8032 test1 failed"
    assert not ed25519_verify(pub, b"x", sig), "RFC8032 test1 negative failed"
    # TEST 2 (1 byte 0x72)
    pub2 = bytes.fromhex(
        "3d4017c3e843895a92b70aa74d1b7ebc9c982ccf2ec4968cc0cd55f12af4660c")
    sig2 = bytes.fromhex(
        "92a009a9f0d4cab8720e820b5f642540a2b27b5416503f8fb3762223ebdb69da"
        "085ac1e43e15996e458f3613d0f11d8c387b2eaeb4302aeeb00d291612bb0c00")
    assert ed25519_verify(pub2, bytes([0x72]), sig2), "RFC8032 test2 failed"


# ─────────────────────────────────────────────────────────────────────────────
# canonical JSON（镜像 lara_json_canonical / Swift canonicalJSON）
# ─────────────────────────────────────────────────────────────────────────────
def _escape(s: str) -> str:
    out = ['"']
    for ch in s:
        o = ord(ch)
        if ch == '"':
            out.append('\\"')
        elif ch == "\\":
            out.append("\\\\")
        elif ch == "\n":
            out.append("\\n")
        elif ch == "\r":
            out.append("\\r")
        elif ch == "\t":
            out.append("\\t")
        elif ch == "\b":
            out.append("\\b")
        elif ch == "\f":
            out.append("\\f")
        elif o < 0x20:
            out.append("\\u%04x" % o)
        else:
            out.append(ch)
    out.append('"')
    return "".join(out)


def canonical_json(obj) -> bytes:
    if isinstance(obj, dict):
        items = []
        for k in sorted(obj.keys(), key=lambda x: x.encode("utf-8")):
            if not isinstance(k, str):
                raise ValueError("non-string key")
            items.append(_escape(k) + ":" + canonical_json(obj[k]).decode("utf-8"))
        return ("{" + ",".join(items) + "}").encode("utf-8")
    if isinstance(obj, list):
        return ("[" + ",".join(canonical_json(v).decode("utf-8") for v in obj) + "]").encode("utf-8")
    if isinstance(obj, str):
        return _escape(obj).encode("utf-8")
    if isinstance(obj, bool):
        return b"true" if obj else b"false"
    if isinstance(obj, int):
        return str(obj).encode()
    if isinstance(obj, float):
        ll = int(obj)
        if obj == float(ll):
            return str(ll).encode()
        return ("%.17g" % obj).encode()
    if obj is None:
        return b"null"
    raise ValueError("unsupported type %r" % type(obj))


def selftest_canonical():
    # 与 Python json.dumps 的标准紧凑格式一致（ASCII key、无 float 时）
    sample = {"b": 1, "a": [True, None, "x\ny\"z", -5], "c": {"k": "v"}}
    expect = json.dumps(sample, sort_keys=True, separators=(",", ":"),
                        ensure_ascii=False).encode("utf-8")
    assert canonical_json(sample) == expect, (canonical_json(sample), expect)
    assert canonical_json({"a": 0xffff_ffff_ffff_ffff}) == b'{"a":18446744073709551615}'


# ─────────────────────────────────────────────────────────────────────────────
# envelope / payload 校验（镜像 ios27profile.swift）
# ─────────────────────────────────────────────────────────────────────────────
class ProfileError(Exception):
    pass


def decode_sig(s: str) -> bytes:
    if not s:
        raise ProfileError("bad-signature-encoding")
    import base64
    try:
        d = base64.b64decode(s, validate=True)
        if len(d) == 64:
            return d
    except Exception:
        pass
    if len(s) == 128:
        try:
            return bytes.fromhex(s)
        except ValueError:
            pass
    raise ProfileError("bad-signature-encoding")


def validate_payload(p, machine, build):
    if p.get("machine") not in (None, machine):
        raise ProfileError("payload-machine-mismatch(%s)" % p.get("machine"))
    if p.get("build") not in (None, build):
        raise ProfileError("payload-build-mismatch(%s)" % p.get("build"))

    comp = p.get("completeness")
    if isinstance(comp, dict):
        if comp.get("covered") != comp.get("total") or (comp.get("total") or 0) < MIN_LARA_OFFSETS:
            raise ProfileError("incomplete(completeness %s/%s)" % (comp.get("covered"), comp.get("total")))
    if isinstance(p.get("missing"), list) and p["missing"]:
        raise ProfileError("incomplete(missing=%d)" % len(p["missing"]))
    lara = p.get("lara_offsets")
    if not isinstance(lara, dict) or len(lara) < MIN_LARA_OFFSETS:
        raise ProfileError("incomplete(lara_offsets)")

    for key in ("carrier_offsets", "extra_db_offsets", "va_layout",
                "slide_pin", "slide_leak", "ane_template"):
        if not isinstance(p.get(key), dict):
            raise ProfileError("invalid-field(missing-%s)" % key)
    if not isinstance(p.get("ane_hwx_cpu_subtype"), int) or p["ane_hwx_cpu_subtype"] <= 0:
        raise ProfileError("invalid-field(ane_hwx_cpu_subtype)")

    va = p["va_layout"]
    bits = va.get("bits")
    if bits not in (39, 42):
        raise ProfileError("invalid-field(va_layout.bits=%s)" % bits)
    wide = bits == 42
    vmask = va.get("va_mask") or 0
    if not vmask or va.get("sign_extend_mask") != (~vmask) & 0xffffffffffffffff:
        raise ProfileError("invalid-field(va_layout.sign_extend_mask)")
    if (va.get("tag_bits"), va.get("tag_mask"), va.get("tag_shift")) != (8, 0xff00000000000000, 56):
        raise ProfileError("invalid-field(va_layout.tag)")
    if va.get("canonical_top_byte") != 0xff:
        raise ProfileError("invalid-field(va_layout.canonical_top_byte)")
    if bool(va.get("top_byte_tag")) != wide or bool(va.get("preserve_tag")) != wide:
        raise ProfileError("invalid-field(va_layout.top_byte_tag/preserve_tag)")
    if va.get("active_band") != ("wide" if wide else "classic"):
        raise ProfileError("invalid-field(va_layout.active_band)")

    ex = p["extra_db_offsets"]
    skb = ex.get("static_kernel_base")
    if isinstance(skb, int):
        is_wide = 0xfffffe0000000000 <= skb < 0xfffffe8000000000
        is_classic = 0xffffff8000000000 <= skb < 0xffffffff00000000
        if (wide and not is_wide) or (not wide and not is_classic):
            raise ProfileError("invalid-field(static_kernel_base=0x%x)" % skb)

    sp = p["slide_pin"]
    if isinstance(sp.get("candidates"), list) and not sp["candidates"]:
        raise ProfileError("invalid-field(slide_pin.candidates-empty)")


def verify_envelope(raw: bytes, machine: str, build: str, device_kernel_uuid: str = ""):
    try:
        env = json.loads(raw)
    except Exception:
        raise ProfileError("envelope-not-json")
    if not isinstance(env, dict):
        raise ProfileError("envelope-not-json")

    if "machine" in env and env["machine"] != machine:
        raise ProfileError("envelope-machine-mismatch(%s)" % env["machine"])
    if "build" in env and env["build"] != build:
        raise ProfileError("envelope-build-mismatch(%s)" % env["build"])
    if "schema" in env and env["schema"] != 1:
        raise ProfileError("envelope-schema-mismatch")

    profile = env.get("profile")
    if not isinstance(profile, dict):
        raise ProfileError("payload-not-object")
    canon = canonical_json(profile)

    sha = env.get("sha256")
    if not isinstance(sha, str) or len(sha) != 64 or hashlib.sha256(canon).hexdigest() != sha.lower():
        raise ProfileError("sha256-mismatch")

    sig_str = env.get("signature_ed25519") or env.get("signature") or ""
    sig = decode_sig(sig_str)
    if not ed25519_verify(PUBKEY, canon, sig):
        raise ProfileError("bad-signature")

    eku = env.get("kernel_uuid") or ""
    pku = profile.get("kernel_uuid") or ""
    if eku and pku and eku.lower() != pku.lower():
        raise ProfileError("kernel-uuid-mismatch(envelope!=payload)")
    ku = eku or pku
    if ku and device_kernel_uuid and ku.lower() != device_kernel_uuid.lower():
        raise ProfileError("kernel-uuid-mismatch(device)")

    validate_payload(profile, machine, build)
    return env, profile


# ─────────────────────────────────────────────────────────────────────────────
# 网络 / 测试
# ─────────────────────────────────────────────────────────────────────────────
def fetch(url: str, fixtures_dir, offline: bool) -> bytes:
    name = url.replace("https://", "").replace("/", "_")
    path = os.path.join(fixtures_dir, name) if fixtures_dir else None
    if path and os.path.exists(path):
        with open(path, "rb") as f:
            return f.read()
    if offline:
        raise RuntimeError("offline: missing fixture %s" % path)
    req = urllib.request.Request(url, headers={"User-Agent": "AppDump-ios27-verify/1.0"})
    with urllib.request.urlopen(req, timeout=30) as r:
        data = r.read()
    if path:
        os.makedirs(fixtures_dir, exist_ok=True)
        with open(path, "wb") as f:
            f.write(data)
    return data


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--fixtures", default=os.path.join(os.path.dirname(os.path.abspath(__file__)), "fixtures"))
    ap.add_argument("--offline", action="store_true")
    args = ap.parse_args()

    selftest_ed25519()
    selftest_canonical()
    print("[ok] ed25519 RFC8032 vectors + canonical json")

    passed = failed = 0

    def check(name, fn, expect_error=None):
        nonlocal passed, failed
        try:
            fn()
            if expect_error is None:
                passed += 1
                print("  PASS  %s" % name)
            else:
                failed += 1
                print("  FAIL  %s (expected %s, got success)" % (name, expect_error))
        except ProfileError as e:
            if expect_error is not None and expect_error in str(e):
                passed += 1
                print("  PASS  %s -> %s" % (name, e))
            else:
                failed += 1
                print("  FAIL  %s -> %s" % (name, e))
        except Exception as e:
            failed += 1
            print("  FAIL  %s -> exception %r" % (name, e))

    for machine, build in SAMPLES:
        url = "%s/v1/profile/%s/%s.json" % (WORKER, machine.replace(",", "%2C"), build)
        try:
            raw = fetch(url, args.fixtures, args.offline)
        except Exception as e:
            print("[skip] %s %s: %s" % (machine, build, e))
            continue
        print("[%s %s]" % (machine, build))
        check("valid profile", lambda raw=raw, m=machine, b=build: verify_envelope(raw, m, b))

        env = json.loads(raw)

        # 负例：篡改 payload 但同步重算 sha256（签名仍是旧的）→ 必须 bad-signature
        def tamper_profile(raw=raw, m=machine, b=build):
            e = json.loads(raw)
            e["profile"]["lara_offsets"]["__tamper__"] = 1
            e["sha256"] = hashlib.sha256(canonical_json(e["profile"])).hexdigest()
            verify_envelope(json.dumps(e).encode(), m, b)
        check("tampered profile (sha recomputed) -> bad-signature", tamper_profile, "bad-signature")

        # 负例：只改 payload 不改 sha256 → sha256-mismatch
        def tamper_profile_nosha(raw=raw, m=machine, b=build):
            e = json.loads(raw)
            e["profile"]["lara_offsets"]["__tamper__"] = 1
            verify_envelope(json.dumps(e).encode(), m, b)
        check("tampered profile -> sha256-mismatch", tamper_profile_nosha, "sha256-mismatch")

        def tamper_sha(raw=raw, m=machine, b=build):
            e = json.loads(raw)
            e["sha256"] = "0" * 64
            verify_envelope(json.dumps(e).encode(), m, b)
        check("tampered sha256 -> sha256-mismatch", tamper_sha, "sha256-mismatch")

        def tamper_sig(raw=raw, m=machine, b=build):
            e = json.loads(raw)
            sig = e["signature_ed25519"]
            e["signature_ed25519"] = ("f" if sig[0] != "f" else "0") + sig[1:]
            verify_envelope(json.dumps(e).encode(), m, b)
        check("tampered signature -> bad-signature", tamper_sig, "bad-signature")

        check("wrong machine -> envelope-machine-mismatch",
              lambda raw=raw, b=build: verify_envelope(raw, "iPhone99,9", b),
              "envelope-machine-mismatch")
        check("wrong build -> envelope-build-mismatch",
              lambda raw=raw, m=machine: verify_envelope(raw, m, "99Z999"),
              "envelope-build-mismatch")
        check("wrong device kernel uuid -> kernel-uuid-mismatch",
              lambda raw=raw, m=machine, b=build: verify_envelope(raw, m, b, "00000000-0000-0000-0000-000000000000"),
              "kernel-uuid-mismatch")

        # 额外检查 payload 关键字段存在
        p = env["profile"]
        print("      va_bits=%s band=%s subtype=%s leak=%s" % (
            p["va_layout"]["bits"], p["va_layout"]["active_band"],
            p["ane_hwx_cpu_subtype"],
            {k: v.get("available") for k, v in p["slide_leak"]["triggers"].items()}))

    # 27.3+：不应存在可用 profile（抽样 iPhone17,5 24C69）
    print("[27.3 availability check]")
    try:
        idx = fetch("%s/v1/index.json" % WORKER, args.fixtures, args.offline)
        d = json.loads(idx)
        bad = [x for x in d["builds"]
               if x["version"] in ("27.3", "27.3.1") and x.get("available") and x["machine"].startswith("iPhone")]
        if bad:
            failed += 1
            print("  FAIL  available iPhone 27.3 profiles: %s" % bad[:3])
        else:
            passed += 1
            print("  PASS  no available iPhone 27.3/27.3.1 profiles")
    except Exception as e:
        print("[skip] index: %s" % e)

    print("\n%d passed, %d failed" % (passed, failed))
    return 0 if failed == 0 else 1


if __name__ == "__main__":
    sys.exit(main())
