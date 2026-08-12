const form = document.getElementById("passwordForm");
const emailInput = document.getElementById("email");
const websiteInput = document.getElementById("website");
const secretInput = document.getElementById("secret");
const lengthInput = document.getElementById("length");
const charsetInput = document.getElementById("charset");

const result = document.getElementById("result");
const passwordOutput = document.getElementById("passwordOutput");
const domainOutput = document.getElementById("domainOutput");
const errorOutput = document.getElementById("error");

const copyButton = document.getElementById("copyPassword");
const toggleButton = document.getElementById("togglePassword");

/*
 * Extracts only the hostname/domain.
 *
 * Examples:
 * https://www.google.com/login
 * -> google.com
 *
 * google.com/signin
 * -> google.com
 *
 * https://accounts.google.com/login?test=1
 * -> accounts.google.com
 */
function extractDomain(value) {
  let input = value.trim().toLowerCase();

  if (!input) {
    throw new Error("Please enter a website.");
  }

  // Add a protocol when the user enters only a domain.
  if (!/^[a-z][a-z0-9+.-]*:\/\//i.test(input)) {
    input = "https://" + input;
  }

  let url;

  try {
    url = new URL(input);
  } catch {
    throw new Error("Please enter a valid website.");
  }

  if (!url.hostname) {
    throw new Error("Unable to extract the website domain.");
  }

  // Remove www. so these produce the same result:
  // www.example.com
  // example.com
  return url.hostname.toLowerCase().replace(/^www\./, "");
}

/*
 * Convert a string into a SHA-256 hexadecimal hash.
 */
async function sha256(text) {
  const encoder = new TextEncoder();
  const data = encoder.encode(text);

  const hashBuffer = await crypto.subtle.digest("SHA-256", data);
  const hashArray = Array.from(new Uint8Array(hashBuffer));

  return hashArray
    .map(byte => byte.toString(16).padStart(2, "0"))
    .join("");
}

/*
 * Creates deterministic characters from the SHA-256 hash.
 *
 * Same input + same settings = same password.
 */
function generateFromHash(hash, length, charset) {
  const characterSets = {
    letters: "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz",
    numbers: "0123456789",
    alphanumeric:
      "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789",
    all:
      "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789!@#$%^&*()-_=+[]{}"
  };

  const characters = characterSets[charset];

  if (!characters) {
    throw new Error("Invalid password type.");
  }

  let password = "";

  /*
   * SHA-256 gives 64 hexadecimal characters.
   * If a longer password is requested, the hash is expanded
   * deterministically using additional SHA-256 rounds.
   */
  let currentHash = hash;
  let position = 0;

  while (password.length < length) {
    if (position >= currentHash.length) {
      currentHash = currentHash + hash;
      position = 0;
    }

    const hexPair = currentHash.substring(position, position + 2);

    if (hexPair.length < 2) {
      currentHash += hash;
      continue;
    }

    const number = parseInt(hexPair, 16);
    password += characters[number % characters.length];

    position += 2;
  }

  /*
   * Guarantee useful character diversity when the selected
   * character set allows it.
   */
  if (length >= 4 && charset === "all") {
    const required = [
      "ABCDEFGHIJKLMNOPQRSTUVWXYZ",
      "abcdefghijklmnopqrstuvwxyz",
      "0123456789",
      "!@#$%^&*()-_=+[]{}"
    ];

    const hashBytes = [];

    for (let i = 0; i < hash.length; i += 2) {
      hashBytes.push(parseInt(hash.substring(i, i + 2), 16));
    }

    for (let i = 0; i < required.length; i++) {
      const index = i % password.length;
      const set = required[i];
      const replacement = set[hashBytes[i] % set.length];

      password =
        password.substring(0, index) +
        replacement +
        password.substring(index + 1);
    }
  }

  return password;
}

function normalizeEmail(email) {
  return email.trim().toLowerCase();
}

function normalizeSecret(secret) {
  return secret.trim();
}

form.addEventListener("submit", async event => {
  event.preventDefault();

  errorOutput.classList.add("hidden");
  result.classList.add("hidden");

  try {
    const email = normalizeEmail(emailInput.value);
    const domain = extractDomain(websiteInput.value);
    const secret = normalizeSecret(secretInput.value);

    const length = Number(lengthInput.value);
    const charset = charsetInput.value;

    if (!email) {
      throw new Error("Please enter your Gmail / email.");
    }

    if (!secret) {
      throw new Error("Please enter your secret key.");
    }

    if (!Number.isInteger(length) || length < 8 || length > 64) {
      throw new Error("Password length must be between 8 and 64.");
    }

    /*
     * IMPORTANT:
     *
     * This is the deterministic master combination.
     *
     * Same:
     *   email
     *   domain
     *   secret
     *   password length
     *   password type
     *
     * will ALWAYS generate the same password.
     *
     * Website paths are deliberately excluded.
     */
    const masterInput = [
      "DPG-V1",
      email,
      domain,
      secret,
      length,
      charset
    ].join("|");

    const hash = await sha256(masterInput);

    const password = generateFromHash(
      hash,
      length,
      charset
    );

    passwordOutput.value = password;
    passwordOutput.type = "password";

    toggleButton.textContent = "Show";
    domainOutput.textContent = `Domain used: ${domain}`;

    result.classList.remove("hidden");
  } catch (error) {
    errorOutput.textContent = error.message || "Something went wrong.";
    errorOutput.classList.remove("hidden");
  }
});

toggleButton.addEventListener("click", () => {
  const isHidden = passwordOutput.type === "password";

  passwordOutput.type = isHidden ? "text" : "password";
  toggleButton.textContent = isHidden ? "Hide" : "Show";
});

copyButton.addEventListener("click", async () => {
  const password = passwordOutput.value;

  if (!password) {
    return;
  }

  try {
    await navigator.clipboard.writeText(password);

    const originalText = copyButton.textContent;
    copyButton.textContent = "Copied";

    setTimeout(() => {
      copyButton.textContent = originalText;
    }, 1200);
  } catch {
    passwordOutput.type = "text";
    passwordOutput.select();
    document.execCommand("copy");

    const originalText = copyButton.textContent;
    copyButton.textContent = "Copied";

    setTimeout(() => {
      copyButton.textContent = originalText;
    }, 1200);
  }
});