import random

from voiceaudit.normalize import (digit_runs, find_pii, fold, luhn_check_digit, luhn_ok, redact, verhoeff_check_digit,
                                  verhoeff_ok)


def test_checksums_known_values():
    assert luhn_ok("4111111111111111") and not luhn_ok("4111111111111112")
    assert verhoeff_ok("2363") and not verhoeff_ok("2364")
    assert verhoeff_check_digit("236") == "3"


def test_checksum_roundtrip_random():
    rng = random.Random(1)
    for _ in range(300):
        body = "".join(rng.choice("0123456789") for _ in range(rng.randrange(5, 18)))
        assert luhn_ok(body + luhn_check_digit(body))
        assert verhoeff_ok(body + verhoeff_check_digit(body))


def test_fold_defeats_obfuscation():
    assert fold("DON\u2019T  C\u200ball") == "dont call"
    assert fold("\u0440ay n\u043ew") == "pay now"           # Cyrillic homoglyphs
    assert fold("\uff11\uff12\uff13") == "123"              # full-width digits


def test_spoken_digits_and_multipliers():
    r = digit_runs(fold("double four five six"))
    assert r and r[0].digits == "4456"
    r = digit_runs(fold("ek do teen char paanch chhe saat aath nau"))
    assert r[0].digits == "123456789"


def test_card_in_all_formats_is_detected_and_redacted():
    card = "4111111111111111"
    for text in ["card 4111 1111 1111 1111", "card 4111-1111-1111-1111", "card " + " ".join(
            "zero one two three four five six seven eight nine".split()[int(d)] for d in card)]:
        f = fold(text)
        hits = find_pii(f)
        assert any(h.kind == "CARD" for h in hits), text
        assert "1111" not in redact(f, hits) and "one one" not in redact(f, hits)


def test_aadhaar_requires_valid_verhoeff_and_ignores_reference_numbers():
    body = "23456789012"
    good = body + verhoeff_check_digit(body)
    assert any(h.kind == "AADHAAR" for h in find_pii(fold(f"aadhaar {good}")))
    assert not any(h.kind == "AADHAAR" for h in find_pii(fold(f"your complaint reference number is {good}")))
    assert not any(h.kind == "AADHAAR" for h in find_pii(fold("number 234567890123")))  # fails checksum


def test_amounts_are_not_redacted_but_otp_dob_are():
    f = fold("pay rs 125000 now")
    assert redact(f, find_pii(f)) == f
    f = fold("your otp is four eight two nine one three")
    assert "redacted" in redact(f, find_pii(f))
    f = fold("dob 14 03 1988")
    assert "1988" not in redact(f, find_pii(f))


def test_pan_and_email_redacted():
    f = fold("pan ABCPK1234F mail me at a.b@example.com")
    r = redact(f, find_pii(f))
    assert "abcpk1234f" not in r and "example.com" not in r
