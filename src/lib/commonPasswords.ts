/**
 * Common-password blocklist.
 *
 * HONEST PROVENANCE: this list was written by hand for this project. It is NOT a
 * breach corpus and NOT a "top 10k" list. It is made of:
 *   1. well-known weak base words (password, qwerty, iloveyou, ...) combined with the
 *      suffixes people typically append (123, 1234, 2026, !, ...);
 *   2. hand-written keyboard walks, digit runs and phrases that are already 12+ chars.
 * Only entries of 12+ characters are kept, because shorter ones are already rejected
 * by the length rule. Matching is case-insensitive. See SECURITY.md (known limits).
 */

const BASE_WORDS = [
  "password", "passw0rd", "p@ssword", "p@ssw0rd", "qwerty", "qwertyuiop", "asdfghjkl", "zxcvbnm",
  "iloveyou", "welcome", "letmein", "admin", "administrator", "football", "baseball", "basketball",
  "monkey", "dragon", "sunshine", "princess", "starwars", "superman", "batman", "pokemon",
  "master", "shadow", "michael", "jennifer", "trustno1", "whatever", "freedom", "computer",
  "internet", "changeme", "secret", "abc123", "login", "hello", "charlie", "liverpool",
  "chelsea", "arsenal", "soccer", "hockey", "summer", "winter", "spring", "autumn",
  "december", "november", "october", "september", "january", "february", "qazwsx",
  "default", "access", "mustang", "harley", "ranger", "jordan", "killer", "pepper",
  "ginger", "cookie", "flower", "lovely", "matrix", "ninja", "azerty", "test", "testing",
];

const SUFFIXES = [
  "", "1", "12", "123", "1234", "12345", "123456", "1234567", "12345678", "!", "!!", "1!", "123!",
  "@123", "#1", "01", "007", "69", "99", "2020", "2021", "2022", "2023", "2024", "2025", "2026",
  "2027", "2024!", "2025!", "2026!",
];

const HAND_WRITTEN = [
  "123456789012", "1234567890123", "12345678901234", "123456789123", "1234567890qwerty",
  "098765432109", "111111111111", "000000000000", "123123123123", "121212121212",
  "qwertyuiop123", "qwertyuiopasdf", "qwertyuiopasdfghjkl", "qwertyuiopasdfghjklzxcvbnm",
  "1q2w3e4r5t6y", "1q2w3e4r5t6y7u", "1qaz2wsx3edc", "1qaz2wsx3edc4rfv", "zaq12wsxcde3",
  "qazwsxedcrfv", "q1w2e3r4t5y6", "asdfghjkl123", "zxcvbnm12345", "abcdefghijkl",
  "abcdefghijklmnop", "abcdefg12345", "abc123abc123", "aaaaaaaaaaaa", "passwordpassword",
  "password1234567", "iloveyouiloveyou", "letmeinletmein", "correcthorsebatterystaple",
  "correct horse battery staple", "correct-horse-battery-staple", "thequickbrownfox",
  "thequickbrownfoxjumpsoverthelazydog", "changemechangeme", "welcometomysite",
  "administrator1", "adminadmin123", "rootroot1234", "letmein123456", "mypassword123",
  "mysecretpassword", "secretpassword", "supersecretpassword", "verysecurepassword",
  "strongpassword", "strongpassword1", "securepassword", "securepassword1",
  "secure-auth-api", "secureauthapi", "secure-auth-api1", "secureauthapi123",
];

function build(): ReadonlySet<string> {
  const out = new Set<string>();
  for (const word of BASE_WORDS) {
    for (const suffix of SUFFIXES) out.add(word + suffix);
    out.add(word + word);
  }
  for (const p of HAND_WRITTEN) out.add(p);
  return new Set([...out].map((p) => p.toLowerCase()).filter((p) => [...p].length >= 12));
}

export const COMMON_PASSWORDS: ReadonlySet<string> = build();
