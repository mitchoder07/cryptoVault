    /**
 * CryptoVault – Secure Message Encryptor (AES-256-GCM)
 * Author: Yusuf Abdullah Olaniyi
 * Description: Encrypts and decrypts messages using the Web Crypto API.
 *              All processing happens locally in the browser.
 */

// ---------- DOM ELEMENTS ----------
// Tabs
const tabs = document.querySelectorAll(".tab");
const encryptPanel = document.getElementById("encryptPanel");
const decryptPanel = document.getElementById("decryptPanel");

// Encrypt elements
const encryptKeyInput = document.getElementById("encryptKey");
const generateKeyBtn = document.getElementById("generateKeyBtn");
const plainMessageInput = document.getElementById("plainMessage");
const encryptBtn = document.getElementById("encryptBtn");
const encryptResultBox = document.getElementById("encryptResultBox");
const encryptedOutput = document.getElementById("encryptedOutput");
const copyEncryptedBtn = document.getElementById("copyEncryptedBtn");

// Decrypt elements
const decryptKeyInput = document.getElementById("decryptKey");
const encryptedInput = document.getElementById("encryptedInput");
const decryptBtn = document.getElementById("decryptBtn");
const decryptResultBox = document.getElementById("decryptResultBox");
const decryptedOutput = document.getElementById("decryptedOutput");
const decryptError = document.getElementById("decryptError");

// ---------- CONSTANTS ----------
const ALGORITHM = "AES-GCM";
const KEY_LENGTH = 256;
const IV_LENGTH = 12; // 96 bits — recommended for GCM

// ---------- UTILITY FUNCTIONS ----------
function generateRandomKey() {
    const chars = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789!@#$%^&*()-_=+[]{}|;:,.<>?";
    let key = "";
    const array = new Uint8Array(32); // 256 bits
    crypto.getRandomValues(array);
    array.forEach(byte => (key += chars[byte % chars.length]));
    return key;
}

async function deriveKey(password) {
    const encoder = new TextEncoder();
    const keyMaterial = await crypto.subtle.importKey(
        "raw",
        encoder.encode(password),
        "PBKDF2",
        false,
        ["deriveBits", "deriveKey"]
    );
    const salt = encoder.encode("CryptoVaultSalt"); // fixed salt for demo — use random in production
    return crypto.subtle.deriveKey(
        {
            name: "PBKDF2",
            salt: salt,
            iterations: 100000,
            hash: "SHA-256",
        },
        keyMaterial,
        { name: ALGORITHM, length: KEY_LENGTH },
        false,
        ["encrypt", "decrypt"]
    );
}

function arrayBufferToBase64(buffer) {
    const bytes = new Uint8Array(buffer);
    let binary = "";
    bytes.forEach(b => (binary += String.fromCharCode(b)));
    return btoa(binary);
}

function base64ToArrayBuffer(base64) {
    try {
        const binary = atob(base64);
        const bytes = new Uint8Array(binary.length);
        for (let i = 0; i < binary.length; i++) {
            bytes[i] = binary.charCodeAt(i);
        }
        return bytes.buffer;
    } catch {
        throw new Error("Invalid base64 format.");
    }
}

// ---------- ENCRYPTION ----------
async function encryptMessage(plainText, password) {
    const encoder = new TextEncoder();
    const key = await deriveKey(password);
    const iv = crypto.getRandomValues(new Uint8Array(IV_LENGTH));
    const encrypted = await crypto.subtle.encrypt(
        { name: ALGORITHM, iv: iv },
        key,
        encoder.encode(plainText)
    );
    // Prepend IV to ciphertext, then base64
    const combined = new Uint8Array(iv.length + new Uint8Array(encrypted).length);
    combined.set(iv);
    combined.set(new Uint8Array(encrypted), iv.length);
    return arrayBufferToBase64(combined.buffer);
}

// ---------- DECRYPTION ----------
async function decryptMessage(encryptedBase64, password) {
    const combined = new Uint8Array(base64ToArrayBuffer(encryptedBase64));
    if (combined.length < IV_LENGTH) {
        throw new Error("Invalid encrypted message format.");
    }
    const iv = combined.slice(0, IV_LENGTH);
    const ciphertext = combined.slice(IV_LENGTH);
    const key = await deriveKey(password);
    const decrypted = await crypto.subtle.decrypt(
        { name: ALGORITHM, iv: iv },
        key,
        ciphertext
    );
    return new TextDecoder().decode(decrypted);
}

// ---------- EVENT LISTENERS ----------
// Tab switching
tabs.forEach(tab => {
    tab.addEventListener("click", () => {
        tabs.forEach(t => t.classList.remove("active"));
        tab.classList.add("active");
        const target = tab.dataset.tab;
        encryptPanel.classList.toggle("active", target === "encrypt");
        decryptPanel.classList.toggle("active", target === "decrypt");
    });
});

// Generate random key
generateKeyBtn.addEventListener("click", () => {
    encryptKeyInput.value = generateRandomKey();
});

// Encrypt button
encryptBtn.addEventListener("click", async () => {
    const message = plainMessageInput.value.trim();
    const password = encryptKeyInput.value.trim();

    if (!message || !password) {
        alert("Please enter both a secret key and a message.");
        return;
    }

    try {
        const encrypted = await encryptMessage(message, password);
        encryptedOutput.value = encrypted;
        encryptResultBox.style.display = "flex";
    } catch (err) {
        alert("Encryption failed: " + err.message);
    }
});

// Copy encrypted message
copyEncryptedBtn.addEventListener("click", () => {
    if (encryptedOutput.value) {
        navigator.clipboard.writeText(encryptedOutput.value).then(() => {
            copyEncryptedBtn.textContent = "✅";
            setTimeout(() => (copyEncryptedBtn.textContent = "📋"), 1500);
        });
    }
});

// Decrypt button
decryptBtn.addEventListener("click", async () => {
    const encrypted = encryptedInput.value.trim();
    const password = decryptKeyInput.value.trim();

    if (!encrypted || !password) {
        alert("Please enter both a secret key and the encrypted message.");
        return;
    }

    try {
        const decrypted = await decryptMessage(encrypted, password);
        decryptedOutput.value = decrypted;
        decryptResultBox.style.display = "flex";
        decryptError.style.display = "none";
    } catch (err) {
        decryptedOutput.value = "";
        decryptResultBox.style.display = "none";
        decryptError.textContent = "❌ Decryption failed. Check your secret key or the encrypted message.";
        decryptError.style.display = "block";
    }
});