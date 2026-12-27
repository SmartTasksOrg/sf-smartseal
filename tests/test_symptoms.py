"""Does this match what you're seeing?  —  sf-smartseal symptom reproduction.

    python -m pytest tests/test_symptoms.py -q
    python tests/test_symptoms.py

Uses the real public API on small example inputs you can edit to match your own case.
"""
import sf_smartseal.core as sl, tempfile, os

def check_symptom_tamper_is_detected():
    """SYMPTOM: a deliverable was altered and passed off as yours."""
    p = tempfile.mktemp(suffix=".txt")
    open(p, "w").write("the thing you shipped")
    r = sl.seal(p)
    ok = sl.verify(p, r)
    open(p, "a").write("...secretly edited")
    bad = sl.verify(p, r)
    os.unlink(p)
    assert ok.valid is True and bad.tampered is True
    return ok, bad


# --- pytest entry points (assertions live in the check_* functions above) ---
def test_symptom_tamper_is_detected():
    check_symptom_tamper_is_detected()


if __name__ == "__main__":
    print("=" * 72)
    print("sf-smartseal — do these symptoms match yours?")
    print("=" * 72)
    ok, bad = check_symptom_tamper_is_detected()
    print("\n[1] 'Someone altered my deliverable and claimed it was mine.'")
    print(f"    sealed, then verified as sent : valid={ok.valid} tampered={ok.tampered}")
    print(f"    one byte changed, re-verified : valid={bad.valid} tampered={bad.tampered}  -> DETECTED")
    print("\nEdit the inputs above to match your own case and re-run.")
    print("ALL CHECKS PASSED - demonstrated on these example inputs.")
    print("(The control fired on these cases; engineering validity, not a field-efficacy claim.)")
