"""
==============================================================================
 PASSWORD STRENGTH ANALYZER + BREACH CHECKER
==============================================================================
What this program does:

1. Asks you to type a password (it stays hidden as you type, like a real
   login screen).
2. Scores how strong that password is, based on length, variety of
   characters, and whether it's a commonly used/guessable password.
3. Checks whether that EXACT password has ever shown up in a known data
   breach, by talking to the "Have I Been Pwned" (HIBP) Pwned Passwords API.
4. Prints a friendly report explaining the results.

This program NEVER sends your actual password anywhere over the internet.
It uses a privacy-preserving trick called "k-Anonymity":
    - I hash (scramble) your password using SHA-1.
    - I only send the FIRST 5 CHARACTERS of that hash to the breach-check
      website.
    - The website sends back a long list of hash-suffixes that share those
      same first 5 characters (usually 300-900 of them).
    - My own computer then checks, locally, whether our full hash is
      anywhere in that list.
This means the real password, and even the full hash of it, never leaves
the computer. Only an unidentifiable 5-character fragment is sent.

This script only uses well-known, free, open-source/public tools:
    - Python's built-in "hashlib" library (does the SHA-1 hashing)
    - Python's built-in "getpass" library (hides your typed password)
    - The "requests" library (open-source, used to call the free HIBP API)
    - The free, no-API-key-required "Pwned Passwords" API from HIBP
==============================================================================
"""


import hashlib   # built into Python -> lets us create a SHA-1 hash (scramble) of text
import getpass   # built into Python -> lets us ask for a password without showing it on screen
import sys       # built into Python -> lets us cleanly exit the program if something goes wrong
import re        # built into Python -> lets us search for patterns inside text (used for character checks)

try:
    import requests  # NOT built-in. This is the one external library we installed.
except ImportError:
    # If "requests" isn't installed, we stop here with a clear, friendly message
    # instead of crashing with a confusing error later in the program.
    print("ERROR: The 'requests' library is not installed.")
    print("Please run this command first:  pip install requests")
    sys.exit(1)  # sys.exit(1) means "stop the program, something went wrong"



# (This is a small sample list for demonstration. Real tools use lists with
# millions of entries, but this keeps our project simple, free, and fast.)

COMMON_WEAK_PASSWORDS = {
    "123456", "123456789", "qwerty", "password", "12345", "12345678",
    "111111", "1234567", "123123", "abc123", "password1", "iloveyou",
    "1q2w3e4r", "qwertyuiop", "admin", "welcome", "monkey", "letmein",
    "dragon", "football", "baseball", "trustno1", "000000", "987654321",
    "qwerty123", "1q2w3e", "sunshine", "princess", "login", "passw0rd",
    "starwars", "shadow", "master", "hello", "freedom", "whatever",
    "qazwsx", "666666", "superman", "1qaz2wsx", "121212", "asdfghjkl"
}


# ---------------------------------------------------------------------------
# LENGTH SCORING
# This function looks at the password's length and returns a point value.
# ---------------------------------------------------------------------------
def score_length(password: str) -> int:
    """
    Give points based on how many characters the password has.
    Returns a number between 0 and 40.
    """
    length = len(password)

    if length < 8:
        return 0          # Too short — modern security standards say 8 is the bare minimum
    elif length < 10:
        return 15
    elif length < 12:
        return 25
    elif length < 16:
        return 35
    else:
        return 40         # 16+ characters is excellent


# ---------------------------------------------------------------------------
# CHARACTER VARIETY SCORING
# A password that mixes lowercase, uppercase, numbers, and symbols is much harder to crack with brute-force tools than one using only lowercase letters.
# ---------------------------------------------------------------------------
def score_character_variety(password: str) -> tuple[int, dict]:
    """
    Checks which "categories" of characters are present, and gives points
    for each category found. Returns (points, details_dict) so we can also
    show the user WHICH categories were missing.
    """
    has_lower = bool(re.search(r"[a-z]", password))     # at least one lowercase letter?
    has_upper = bool(re.search(r"[A-Z]", password))     # at least one uppercase letter?
    has_digit = bool(re.search(r"[0-9]", password))     # at least one number?
    # Anything that's not a letter or number counts as a "symbol"
    has_symbol = bool(re.search(r"[^a-zA-Z0-9]", password))

    details = {
        "lowercase letters": has_lower,
        "uppercase letters": has_upper,
        "numbers": has_digit,
        "symbols (e.g. ! @ # $ %)": has_symbol,
    }

    # Each category present is worth 10 points, so the max here is 40
    points = sum(10 for present in details.values() if present)
    return points, details


# ---------------------------------------------------------------------------
# COMMON-PASSWORD PENALTY
# If the password is in our "extremely common" list, we heavily penalize it because attackers always try these first.
# ---------------------------------------------------------------------------
def score_common_password_penalty(password: str) -> tuple[int, bool]:
    """
    Returns (points, is_common).
    If the password (lowercased) is in our common list, we give -50 points
    (a heavy penalty) no matter how long or complex it otherwise looks.

    We also catch a very common attacker trick: people take a common word
    and just tack numbers/symbols onto the end (e.g. "password123",
    "password!", "qwerty2024"). So we ALSO strip any trailing digits and
    symbols off the end and check THAT against the common list too.
    """
    lowered = password.lower()

    # Remove any trailing digits/symbols, e.g. "password123!" -> "password"
    stripped = re.sub(r"[\d\W_]+$", "", lowered)

    is_common = (lowered in COMMON_WEAK_PASSWORDS) or (stripped in COMMON_WEAK_PASSWORDS)
    points = -50 if is_common else 20  # reward NOT being a common password
    return points, is_common


# ---------------------------------------------------------------------------
# COMBINING EVERYTHING INTO ONE OVERALL STRENGTH SCORE
# ---------------------------------------------------------------------------
def calculate_strength(password: str) -> dict:
    """
    Runs all the scoring functions above and combines them into:
      - a final score out of 100 (clamped so it can't go below 0 or above 100)
      - a human-readable label like "Weak" or "Strong"
      - the supporting details, so we can explain WHY it got that score
    """
    if len(password) == 0:
        return {
            "score": 0,
            "label": "VERY WEAK (no password entered)",
            "length": 0,
            "variety_details": {
                "lowercase letters": False,
                "uppercase letters": False,
                "numbers": False,
                "symbols (e.g. ! @ # $ %)": False,
            },
            "is_common_password": False,
        }

    length_points = score_length(password)
    variety_points, variety_details = score_character_variety(password)
    common_points, is_common = score_common_password_penalty(password)

    raw_total = length_points + variety_points + common_points

    # Clamping the score between 0 and 100 (so penalties can't make it negative and bonuses can't push it above 100)
    final_score = max(0, min(100, raw_total))

    # Turning the number into a friendly label
    if is_common:
        label = "VERY WEAK (this is a commonly used password!)"
    elif final_score < 40:
        label = "WEAK"
    elif final_score < 65:
        label = "MODERATE"
    elif final_score < 85:
        label = "STRONG"
    else:
        label = "VERY STRONG"

    return {
        "score": final_score,
        "label": label,
        "length": len(password),
        "variety_details": variety_details,
        "is_common_password": is_common,
    }


# ---------------------------------------------------------------------------
# BREACH CHECK USING HAVE I BEEN PWNED (k-ANONYMITY METHOD)
# ---------------------------------------------------------------------------
def check_password_breached(password: str) -> int | None:
    """
    Checks if this exact password has appeared in known data breaches.

    Returns:
      - An integer >= 0  -> the number of times it has been seen in breaches
                            (0 means "not found, looks safe from this check")
      - None              -> something went wrong (e.g. no internet connection),
                            so we genuinely don't know

    HOW THE PRIVACY-SAFE CHECK WORKS, STEP BY STEP:
      1. Convert the password into a SHA-1 hash (a long scrambled fingerprint).
      2. Split that hash into the first 5 characters ("prefix") and the rest
         ("suffix").
      3. Send ONLY the prefix to the HIBP API (e.g. "5BAA6").
      4. The API replies with every hash suffix in their breach database that
         starts with that same prefix (hundreds of them, none identifiable
         as "yours").
      5. We then search, on OUR side, whether our own suffix appears in that
         returned list. If yes, it tells us how many times it's been seen.
    """
    # Step 1: Hash the password with SHA-1 and convert it to uppercase hex text
    # Example: "password123" -> "CBFDAC6008F9CAB4083784CBD1874F76618D2A97"
    sha1_hash = hashlib.sha1(password.encode("utf-8")).hexdigest().upper()

    # Step 2: Split into prefix (first 5 chars) and suffix (everything else)
    prefix = sha1_hash[:5]
    suffix = sha1_hash[5:]

    # Step 3: Call the free, public HIBP "Pwned Passwords" API.
    # No API key is required for this specific endpoint.
    url = f"https://api.pwnedpasswords.com/range/{prefix}"

    try:
        # timeout=10 means: "if there's no response within 10 seconds, give up"
        # This stops the program from freezing forever if the internet is down.
        response = requests.get(url, timeout=10)
        response.raise_for_status()  # raises an error if the server returned a failure code (e.g. 500)
    except requests.exceptions.RequestException as error:
        # This catches ANY networking problem: no internet, DNS failure, timeout, server error, etc. We tell the user clearly instead of crashing.
        print(f"\n[!] Could not reach the breach-check service: {error}")
        print("[!] Skipping breach check. Check your internet connection and try again.")
        return None

    # Step 4: The response body is plain text, one line per matching suffix,
    # in the format:   SUFFIX:COUNT
    # Example line:    003D68EB55068C33ACE09247EE4C639306B:3
    for line in response.text.splitlines():
        line_suffix, count_str = line.split(":")
        if line_suffix == suffix:
            # Step 5: Found a match — this exact password has been breached
            return int(count_str)

    # If we never found a match in the list, the password was NOT found
    # in any known breach (as far as HIBP's database knows).
    return 0


# ---------------------------------------------------------------------------
#PRINTING A NICE, READABLE REPORT
# ---------------------------------------------------------------------------
def print_report(strength: dict, breach_count: int | None) -> None:
    """Prints a formatted, easy-to-read summary of all results."""
    print("\n" + "=" * 60)
    print(" PASSWORD STRENGTH REPORT")
    print("=" * 60)

    print(f"Length:          {strength['length']} characters")
    print(f"Overall Score:   {strength['score']} / 100")
    print(f"Strength Rating: {strength['label']}")

    print("\nCharacter variety check:")
    for category, present in strength["variety_details"].items():
        symbol = "[YES]" if present else "[ NO]"
        print(f"   {symbol}  {category}")

    if strength["is_common_password"]:
        print("\n[!!] WARNING: This is one of the most commonly used passwords")
        print("     in the world. It would be guessed almost instantly.")

    print("\n" + "-" * 60)
    print(" BREACH CHECK (Have I Been Pwned)")
    print("-" * 60)

    if breach_count is None:
        print("Status: UNKNOWN (could not connect to the breach-check service)")
    elif breach_count == 0:
        print("Status: GOOD — this password was NOT found in any known breach.")
    else:
        print(f"Status: COMPROMISED — this password has appeared in breaches")
        print(f"        approximately {breach_count:,} time(s).")
        print("        Do NOT use this password for any account.")

    print("=" * 60 + "\n")


# ---------------------------------------------------------------------------
# THE MAIN PROGRAM
# This is the function that actually RUNS when you start the script.
# It ties together everything above, in order.
# ---------------------------------------------------------------------------
def main():
    print("=" * 60)
    print(" PASSWORD STRENGTH ANALYZER + BREACH CHECKER")
    print("=" * 60)
    print("Your password will NOT be shown on screen as you type.")
    print("Your password is NEVER sent anywhere in full — see README.md")
    print("for a full explanation of the privacy-safe method used.\n")
    password = getpass.getpass("Enter the password you want to check: ")

    if not password:
        print("\nNo password entered. Exiting.")
        sys.exit(0)

    # Step 1: Calculate the local strength score (no internet needed for this part)
    strength = calculate_strength(password)

    # Step 2: Check it against the breach database (needs internet)
    print("\nChecking against known data breaches, please wait...")
    breach_count = check_password_breached(password)

    # Step 3: Show the final report
    print_report(strength, breach_count)

if __name__ == "__main__":
    main()
