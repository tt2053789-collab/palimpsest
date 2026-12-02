import { ml_kem768 } from "./ml-kem.bundle.mjs";
import { ml_dsa65 } from "./ml-dsa.bundle.mjs";

(() => {
      const ITERATIONS = 600000;
      const LEGACY_ITERATIONS = 310000;
      const MIN_PASSPHRASE_LENGTH = 16;
      const FORMAT_PREFIX = "PALIMPSEST:v1:";
      const FORMAT_PREFIX_V2 = "PALIMPSEST:v2:";
      const PQ_FORMAT_PREFIX = "PALIMPSEST:PQ:v1:";
      const KEY_BACKUP_FORMAT = "PALIMPSEST:KEYBACKUP:v1";
      const KEY_BACKUP_MAX_BYTES = 65536;
      const PQ_KDF_INFO = "Palimpsest PQC v1 AES-256-GCM";
      const PQ_ALGORITHMS = {
        kem: "ML-KEM-768",
        cipher: "AES-256-GCM",
        kdf: "HKDF-SHA-256",
        signatureAlgorithm: "ML-DSA-65"
      };
      const encoder = new TextEncoder();
      const decoder = new TextDecoder("utf-8", { fatal: true });
      const pqLibrary = { mlKem: ml_kem768, mlDsa: ml_dsa65 };

      const encryptTab = document.getElementById("encrypt-tab");
      const decryptTab = document.getElementById("decrypt-tab");
      const pqEncryptTab = document.getElementById("pq-encrypt-tab");
      const pqDecryptTab = document.getElementById("pq-decrypt-tab");
      const tabs = [
        { element: encryptTab, mode: "encrypt" },
        { element: decryptTab, mode: "decrypt" },
        { element: pqEncryptTab, mode: "pq-encrypt" },
        { element: pqDecryptTab, mode: "pq-decrypt" }
      ];
      const panel = document.getElementById("tool-panel");
      const source = document.getElementById("source-text");
      const result = document.getElementById("result-text");
      const passphrase = document.getElementById("passphrase");
      const passphraseRow = document.getElementById("passphrase-row");
      const pqFields = document.getElementById("pq-fields");
      const pqKeyOne = document.getElementById("pq-key-one");
      const pqKeyTwo = document.getElementById("pq-key-two");
      const pqKeyOneLabel = document.getElementById("pq-key-one-label");
      const pqKeyTwoLabel = document.getElementById("pq-key-two-label");
      const pqFingerprint = document.getElementById("pq-fingerprint");
      const pqGuidance = document.getElementById("pq-guidance");
      const algorithmName = document.getElementById("algorithm-name");
      const algorithmDetail = document.getElementById("algorithm-detail");
      const inputLabel = document.getElementById("input-label");
      const inputHint = document.getElementById("input-hint");
      const resultHint = document.getElementById("result-hint");
      const sampleButton = document.getElementById("sample-button");
      const copyButton = document.getElementById("copy-button");
      const actionButton = document.getElementById("action-button");
      const actionLabel = document.getElementById("action-label");
      const status = document.getElementById("status-message");
      const showKey = document.getElementById("show-key");
      const generateKeysButton = document.getElementById("generate-keys");
      const generatedKeys = document.getElementById("generated-keys");
      const backupPassphrase = document.getElementById("key-backup-passphrase");
      const backupPassphraseConfirm = document.getElementById("key-backup-confirm");
      const downloadKeyBackupButton = document.getElementById("download-key-backup");
      const restoreKeyBackupButton = document.getElementById("restore-key-backup");
      const keyBackupFile = document.getElementById("key-backup-file");
      let mode = "encrypt";
      let fingerprintRevision = 0;

      function setMessage(message, kind) {
        status.textContent = message;
        status.dataset.kind = kind || "";
      }

      function isEncryptMode(value) {
        return value === "encrypt" || value === "pq-encrypt";
      }

      function isPqMode(value) {
        return value.startsWith("pq-");
      }

      function setMode(nextMode) {
        mode = nextMode;
        const encrypting = isEncryptMode(mode);
        const postQuantum = isPqMode(mode);
        const selectedTab = tabs.find(tab => tab.mode === mode);
        tabs.forEach(tab => tab.element.setAttribute("aria-selected", String(tab.mode === mode)));
        panel.setAttribute("aria-labelledby", selectedTab.element.id);
        passphraseRow.hidden = postQuantum;
        pqFields.hidden = !postQuantum;
        pqGuidance.hidden = !postQuantum;
        algorithmName.textContent = postQuantum
          ? "ML-KEM-768 · AES-256-GCM"
          : "AES-256 GCM";
        algorithmDetail.textContent = postQuantum ? "ML-DSA-65 signatures" : "PBKDF2 key derivation";
        inputLabel.textContent = encrypting ? "Your text" : "Encrypted text";
        inputHint.textContent = postQuantum
          ? (encrypting ? "Plain text" : "Signed PQC package")
          : (encrypting ? "Plain text" : "PALIMPSEST:v1/v2 format");
        resultHint.textContent = postQuantum
          ? (encrypting ? "Signed encrypted package" : "Verified plain text")
          : (encrypting ? "Encrypted text" : "Decrypted text");
        source.placeholder = encrypting
          ? "Enter a note, formula, or passage to protect…"
          : (postQuantum
            ? "Paste a PALIMPSEST:PQ:v1 signed package…"
            : "Paste a PALIMPSEST:v1 or v2 encrypted message…");
        actionLabel.textContent = postQuantum
          ? (encrypting ? "Encrypt & sign" : "Verify & decrypt")
          : (encrypting ? "Encrypt text" : "Decrypt text");
        pqKeyOneLabel.textContent = encrypting
          ? "Recipient ML-KEM-768 public key (base64)"
          : "Your ML-KEM-768 private key (base64)";
        pqKeyTwoLabel.textContent = encrypting
          ? "Your ML-DSA-65 private signing key (base64)"
          : "Trusted sender ML-DSA-65 public key (base64)";
        pqKeyOne.placeholder = encrypting
          ? "Paste the recipient's public key"
          : "Paste your private key";
        pqKeyTwo.placeholder = encrypting
          ? "Paste your private signing key"
          : "Paste the sender's trusted public key";
        pqGuidance.textContent = encrypting
          ? "Encrypt to the recipient's ML-KEM public key and sign with your ML-DSA private key. Compare the recipient key fingerprint through a separate trusted channel."
          : "Decrypt with your ML-KEM private key and verify using the sender's ML-DSA public key. Compare its displayed fingerprint through a separate trusted channel.";
        pqGuidance.textContent += " Cryptography code is bundled with this page; no crypto code is loaded from a CDN.";
        sampleButton.hidden = !encrypting;
        result.value = "";
        if (postQuantum) {
          updatePqFingerprint();
        } else {
          fingerprintRevision += 1;
          pqFingerprint.hidden = true;
          pqFingerprint.textContent = "";
        }
        if (!postQuantum) {
          setMessage(encrypting
            ? "Use a unique passphrase of at least 16 characters and keep it somewhere safe. It cannot be recovered."
            : "Enter the same passphrase used to encrypt this text.", "");
        } else {
          setMessage("Post-quantum algorithms are ready. Use the correct keys for this message.", "");
        }
      }

      function bytesToBase64(bytes) {
        let binary = "";
        const chunkSize = 0x8000;
        for (let offset = 0; offset < bytes.length; offset += chunkSize) {
          binary += String.fromCharCode(...bytes.subarray(offset, offset + chunkSize));
        }
        return btoa(binary);
      }

      function base64ToBytes(value) {
        let binary;
        try {
          binary = atob(value.trim());
        } catch (error) {
          throw new Error("A key or encrypted field is not valid base64.");
        }
        const bytes = new Uint8Array(binary.length);
        for (let i = 0; i < binary.length; i += 1) bytes[i] = binary.charCodeAt(i);
        return bytes;
      }

      function requireLength(bytes, length, label) {
        if (bytes.length !== length) {
          throw new Error(label + " has an incorrect length. Check that you copied the complete key or message.");
        }
        return bytes;
      }

      function equalBytes(left, right) {
        return left.length === right.length && left.every((byte, index) => byte === right[index]);
      }

      async function fingerprint(bytes) {
        const digest = new Uint8Array(await crypto.subtle.digest("SHA-256", bytes));
        return Array.from(digest, byte => byte.toString(16).padStart(2, "0"))
          .join("")
          .match(/.{4}/g)
          .join(" ");
      }

      async function updatePqFingerprint() {
        const revision = ++fingerprintRevision;
        const kemPublicKey = mode === "pq-encrypt";
        const value = kemPublicKey ? pqKeyOne.value : pqKeyTwo.value;
        const label = kemPublicKey ? "ML-KEM-768" : "ML-DSA-65";
        if (!value.trim()) {
          pqFingerprint.hidden = true;
          pqFingerprint.textContent = "";
          return;
        }
        pqFingerprint.hidden = false;
        pqFingerprint.textContent = "Calculating public-key fingerprint…";
        try {
          const bytes = requireLength(
            base64ToBytes(value),
            kemPublicKey ? 1184 : 1952,
            "The " + label + " public key"
          );
          const valueFingerprint = await fingerprint(bytes);
          if (revision !== fingerprintRevision) return;
          pqFingerprint.textContent = label + " public-key SHA-256 fingerprint: " + valueFingerprint;
        } catch (error) {
          if (revision !== fingerprintRevision) return;
          pqFingerprint.textContent = error instanceof Error
            ? "Fingerprint unavailable: " + error.message
            : "Fingerprint unavailable. Check the public key.";
        }
      }

      async function deriveKey(secret, salt, iterations) {
        const material = await crypto.subtle.importKey(
          "raw",
          encoder.encode(secret),
          "PBKDF2",
          false,
          ["deriveKey"]
        );
        return crypto.subtle.deriveKey(
          { name: "PBKDF2", salt, iterations, hash: "SHA-256" },
          material,
          { name: "AES-GCM", length: 256 },
          false,
          ["encrypt", "decrypt"]
        );
      }

      async function encryptText(plaintext, secret) {
        const salt = crypto.getRandomValues(new Uint8Array(16));
        const iv = crypto.getRandomValues(new Uint8Array(12));
        const key = await deriveKey(secret, salt, ITERATIONS);
        const ciphertext = await crypto.subtle.encrypt(
          {
            name: "AES-GCM",
            iv,
            additionalData: encoder.encode(FORMAT_PREFIX_V2 + ITERATIONS)
          },
          key,
          encoder.encode(plaintext)
        );
        return FORMAT_PREFIX_V2 + JSON.stringify({
          iterations: ITERATIONS,
          salt: bytesToBase64(salt),
          iv: bytesToBase64(iv),
          data: bytesToBase64(new Uint8Array(ciphertext))
        });
      }

      async function decryptText(payload, secret) {
        const version2 = payload.startsWith(FORMAT_PREFIX_V2);
        const prefix = version2 ? FORMAT_PREFIX_V2 : FORMAT_PREFIX;
        if (!payload.startsWith(prefix)) {
          throw new Error("This does not look like a PALIMPSEST:v1 or v2 encrypted message.");
        }
        let envelope;
        try {
          envelope = JSON.parse(payload.slice(prefix.length));
          if (!envelope || typeof envelope.salt !== "string" ||
              typeof envelope.iv !== "string" || typeof envelope.data !== "string") {
            throw new Error("The encrypted message is incomplete.");
          }
        } catch (error) {
          if (error instanceof SyntaxError) throw new Error("The encrypted message is damaged or incomplete.");
          throw error;
        }
        const iterations = version2 ? envelope.iterations : LEGACY_ITERATIONS;
        if (version2 && iterations !== ITERATIONS) {
          throw new Error("The encrypted message uses an unsupported PBKDF2 work factor.");
        }
        const salt = base64ToBytes(envelope.salt);
        const iv = base64ToBytes(envelope.iv);
        const ciphertext = base64ToBytes(envelope.data);
        if (salt.length !== 16 || iv.length !== 12 || ciphertext.length < 16) {
          throw new Error("The encrypted message is damaged or incomplete.");
        }
        const key = await deriveKey(secret, salt, iterations);
        const algorithm = { name: "AES-GCM", iv };
        if (version2) algorithm.additionalData = encoder.encode(FORMAT_PREFIX_V2 + iterations);
        const plaintext = await crypto.subtle.decrypt(algorithm, key, ciphertext);
        return decoder.decode(plaintext);
      }

      async function derivePqAesKey(sharedSecret, salt) {
        const material = await crypto.subtle.importKey("raw", sharedSecret, "HKDF", false, ["deriveKey"]);
        return crypto.subtle.deriveKey(
          { name: "HKDF", hash: "SHA-256", salt, info: encoder.encode(PQ_KDF_INFO) },
          material,
          { name: "AES-GCM", length: 256 },
          false,
          ["encrypt", "decrypt"]
        );
      }

      function signedFields(envelope) {
        return {
          version: 1,
          kem: PQ_ALGORITHMS.kem,
          cipher: PQ_ALGORITHMS.cipher,
          kdf: PQ_ALGORITHMS.kdf,
          signatureAlgorithm: PQ_ALGORITHMS.signatureAlgorithm,
          signer: envelope.signer,
          encapsulation: envelope.encapsulation,
          salt: envelope.salt,
          iv: envelope.iv,
          ciphertext: envelope.ciphertext
        };
      }

      async function encryptPqText(plaintext, recipientPublicText, signingSecretText, library) {
        const recipientPublicKey = requireLength(
          base64ToBytes(recipientPublicText),
          1184,
          "The recipient's ML-KEM-768 public key"
        );
        const signingSecretKey = requireLength(
          base64ToBytes(signingSecretText),
          4032,
          "Your ML-DSA-65 private key"
        );
        const signerPublicKey = library.mlDsa.getPublicKey(signingSecretKey);
        const encapsulated = library.mlKem.encapsulate(recipientPublicKey);
        const salt = crypto.getRandomValues(new Uint8Array(16));
        const iv = crypto.getRandomValues(new Uint8Array(12));
        const aesKey = await derivePqAesKey(encapsulated.sharedSecret, salt);
        const ciphertext = await crypto.subtle.encrypt(
          { name: "AES-GCM", iv },
          aesKey,
          encoder.encode(plaintext)
        );
        const fields = signedFields({
          signer: bytesToBase64(signerPublicKey),
          encapsulation: bytesToBase64(encapsulated.cipherText),
          salt: bytesToBase64(salt),
          iv: bytesToBase64(iv),
          ciphertext: bytesToBase64(new Uint8Array(ciphertext))
        });
        const signature = library.mlDsa.sign(encoder.encode(PQ_FORMAT_PREFIX + JSON.stringify(fields)), signingSecretKey);
        return PQ_FORMAT_PREFIX + JSON.stringify({
          ...fields,
          signature: bytesToBase64(signature)
        });
      }

      async function decryptPqText(payload, recipientSecretText, trustedSignerText, library) {
        if (!payload.startsWith(PQ_FORMAT_PREFIX)) {
          throw new Error("This does not look like a PALIMPSEST:PQ:v1 signed package.");
        }
        let envelope;
        try {
          envelope = JSON.parse(payload.slice(PQ_FORMAT_PREFIX.length));
        } catch (error) {
          throw new Error("The post-quantum package is damaged or incomplete.");
        }
        if (!envelope || envelope.version !== 1 ||
            envelope.kem !== PQ_ALGORITHMS.kem ||
            envelope.cipher !== PQ_ALGORITHMS.cipher ||
            envelope.kdf !== PQ_ALGORITHMS.kdf ||
            envelope.signatureAlgorithm !== PQ_ALGORITHMS.signatureAlgorithm ||
            typeof envelope.signer !== "string" ||
            typeof envelope.encapsulation !== "string" ||
            typeof envelope.salt !== "string" ||
            typeof envelope.iv !== "string" ||
            typeof envelope.ciphertext !== "string" ||
            typeof envelope.signature !== "string") {
          throw new Error("The package is incomplete or uses an unsupported algorithm version.");
        }

        const trustedSigner = requireLength(
          base64ToBytes(trustedSignerText),
          1952,
          "The trusted ML-DSA-65 public key"
        );
        const embeddedSigner = requireLength(
          base64ToBytes(envelope.signer),
          1952,
          "The sender's ML-DSA-65 public key in the package"
        );
        if (!embeddedSigner.every((byte, index) => byte === trustedSigner[index])) {
          throw new Error("The package was signed by a different key. Verify the sender's public key through a trusted channel.");
        }
        const signature = requireLength(
          base64ToBytes(envelope.signature),
          3309,
          "The ML-DSA-65 signature"
        );
        const fields = signedFields(envelope);
        const valid = library.mlDsa.verify(
          signature,
          encoder.encode(PQ_FORMAT_PREFIX + JSON.stringify(fields)),
          trustedSigner
        );
        if (!valid) {
          throw new Error("The ML-DSA signature is invalid. The package may have been changed or forged.");
        }

        const recipientSecretKey = requireLength(
          base64ToBytes(recipientSecretText),
          2400,
          "Your ML-KEM-768 private key"
        );
        const encapsulation = requireLength(
          base64ToBytes(envelope.encapsulation),
          1088,
          "The ML-KEM-768 encapsulation"
        );
        const salt = requireLength(base64ToBytes(envelope.salt), 16, "The HKDF salt");
        const iv = requireLength(base64ToBytes(envelope.iv), 12, "The AES-GCM nonce");
        const ciphertext = base64ToBytes(envelope.ciphertext);
        if (ciphertext.length < 16) {
          throw new Error("The encrypted text is damaged or incomplete.");
        }
        const sharedSecret = library.mlKem.decapsulate(encapsulation, recipientSecretKey);
        const aesKey = await derivePqAesKey(sharedSecret, salt);
        const plaintext = await crypto.subtle.decrypt({ name: "AES-GCM", iv }, aesKey, ciphertext);
        return decoder.decode(plaintext);
      }

      async function copyText(value) {
        await navigator.clipboard.writeText(value);
      }

      async function restoreKeyBackup(file) {
        if (file.size > KEY_BACKUP_MAX_BYTES) {
          throw new Error("The backup file is larger than expected.");
        }
        let envelope;
        try {
          envelope = JSON.parse(await file.text());
        } catch (error) {
          throw new Error("The backup file is not valid JSON.");
        }
        if (!envelope || envelope.format !== KEY_BACKUP_FORMAT ||
            envelope.kdf !== "PBKDF2-SHA-256" ||
            envelope.cipher !== "AES-256-GCM" ||
            envelope.iterations !== ITERATIONS ||
            typeof envelope.salt !== "string" ||
            typeof envelope.iv !== "string" ||
            typeof envelope.data !== "string") {
          throw new Error("The file is not a supported Palimpsest key backup.");
        }
        const salt = requireLength(base64ToBytes(envelope.salt), 16, "The backup salt");
        const iv = requireLength(base64ToBytes(envelope.iv), 12, "The backup nonce");
        const ciphertext = base64ToBytes(envelope.data);
        if (ciphertext.length < 16) throw new Error("The backup file is damaged or incomplete.");
        const key = await deriveKey(backupPassphrase.value, salt, envelope.iterations);
        const plaintext = await crypto.subtle.decrypt(
          {
            name: "AES-GCM",
            iv,
            additionalData: encoder.encode(KEY_BACKUP_FORMAT + ":" + envelope.iterations)
          },
          key,
          ciphertext
        );
        let keys;
        try {
          keys = JSON.parse(decoder.decode(plaintext));
        } catch (error) {
          throw new Error("The decrypted backup contents are damaged.");
        }
        if (!keys || typeof keys.kemPublic !== "string" ||
            typeof keys.kemPrivate !== "string" ||
            typeof keys.dsaPublic !== "string" ||
            typeof keys.dsaPrivate !== "string") {
          throw new Error("The decrypted backup does not contain both key pairs.");
        }
        const kemPublic = requireLength(base64ToBytes(keys.kemPublic), 1184, "The backup ML-KEM-768 public key");
        const kemPrivate = requireLength(base64ToBytes(keys.kemPrivate), 2400, "The backup ML-KEM-768 private key");
        const dsaPublic = requireLength(base64ToBytes(keys.dsaPublic), 1952, "The backup ML-DSA-65 public key");
        const dsaPrivate = requireLength(base64ToBytes(keys.dsaPrivate), 4032, "The backup ML-DSA-65 private key");
        if (!equalBytes(pqLibrary.mlKem.getPublicKey(kemPrivate), kemPublic) ||
            !equalBytes(pqLibrary.mlDsa.getPublicKey(dsaPrivate), dsaPublic)) {
          throw new Error("The public and private keys in the backup do not match.");
        }
        document.getElementById("kem-public-key").value = bytesToBase64(kemPublic);
        document.getElementById("kem-private-key").value = bytesToBase64(kemPrivate);
        document.getElementById("dsa-public-key").value = bytesToBase64(dsaPublic);
        document.getElementById("dsa-private-key").value = bytesToBase64(dsaPrivate);
        document.getElementById("kem-public-fingerprint").textContent =
          "SHA-256 public-key fingerprint: " + await fingerprint(kemPublic);
        document.getElementById("dsa-public-fingerprint").textContent =
          "SHA-256 public-key fingerprint: " + await fingerprint(dsaPublic);
        generatedKeys.hidden = false;
        downloadKeyBackupButton.disabled = false;
        if (isPqMode(mode)) updatePqFingerprint();
      }

      tabs.forEach((tab, index) => {
        tab.element.addEventListener("click", () => setMode(tab.mode));
        tab.element.addEventListener("keydown", event => {
          if (event.key === "ArrowRight" || event.key === "ArrowLeft") {
            event.preventDefault();
            const direction = event.key === "ArrowRight" ? 1 : -1;
            tabs[(index + direction + tabs.length) % tabs.length].element.focus();
          }
        });
      });

      pqKeyOne.addEventListener("input", updatePqFingerprint);
      pqKeyTwo.addEventListener("input", updatePqFingerprint);

      sampleButton.addEventListener("click", () => {
        source.value = "There is geometry in the humming of the strings.\n— Pythagoras";
        source.focus();
        setMessage("Example loaded. Add the required key material to protect it.", "");
      });

      showKey.addEventListener("click", () => {
        const showing = passphrase.type === "password";
        passphrase.type = showing ? "text" : "password";
        showKey.setAttribute("aria-pressed", String(showing));
        showKey.setAttribute("aria-label", showing ? "Hide passphrase" : "Show passphrase");
      });

      copyButton.addEventListener("click", async () => {
        if (!result.value) {
          setMessage("There is no result to copy yet.", "error");
          return;
        }
        try {
          await copyText(result.value);
          setMessage("Result copied to your clipboard.", "success");
        } catch (error) {
          setMessage("Could not access the clipboard. Select and copy the result manually.", "error");
        }
      });

      document.querySelectorAll(".copy-generated-key").forEach(button => {
        button.addEventListener("click", async () => {
          const value = document.getElementById(button.dataset.copy).value;
          if (!value) {
            setMessage("Generate the key pairs before copying a key.", "error");
            return;
          }
          try {
            await copyText(value);
            setMessage("Key copied. Treat private keys as secret.", "success");
          } catch (error) {
            setMessage("Could not access the clipboard. Select and copy the key manually.", "error");
          }
        });
      });

      generateKeysButton.addEventListener("click", async () => {
        generateKeysButton.disabled = true;
        downloadKeyBackupButton.disabled = true;
        setMessage("Generating key pairs in this browser…", "");
        try {
          const kemKeys = pqLibrary.mlKem.keygen();
          const dsaKeys = pqLibrary.mlDsa.keygen();
          document.getElementById("kem-public-key").value = bytesToBase64(kemKeys.publicKey);
          document.getElementById("kem-private-key").value = bytesToBase64(kemKeys.secretKey);
          document.getElementById("dsa-public-key").value = bytesToBase64(dsaKeys.publicKey);
          document.getElementById("dsa-private-key").value = bytesToBase64(dsaKeys.secretKey);
          document.getElementById("kem-public-fingerprint").textContent =
            "SHA-256 public-key fingerprint: " + await fingerprint(kemKeys.publicKey);
          document.getElementById("dsa-public-fingerprint").textContent =
            "SHA-256 public-key fingerprint: " + await fingerprint(dsaKeys.publicKey);
          generatedKeys.hidden = false;
          downloadKeyBackupButton.disabled = false;
          setMessage("Key pairs generated in this browser. Download an encrypted backup or save the private keys before closing the page.", "success");
        } catch (error) {
          setMessage("Key generation failed. " + (error instanceof Error ? error.message : ""), "error");
        } finally {
          generateKeysButton.disabled = false;
          downloadKeyBackupButton.disabled = generatedKeys.hidden;
        }
      });

      restoreKeyBackupButton.addEventListener("click", () => {
        if (!backupPassphrase.value) {
          setMessage("Enter the backup passphrase, then select the backup file.", "error");
          backupPassphrase.focus();
          return;
        }
        keyBackupFile.click();
      });

      keyBackupFile.addEventListener("change", async () => {
        const file = keyBackupFile.files && keyBackupFile.files[0];
        if (!file) return;
        if (!backupPassphrase.value) {
          setMessage("Enter the backup passphrase to restore these keys.", "error");
          backupPassphrase.focus();
          keyBackupFile.value = "";
          return;
        }
        restoreKeyBackupButton.disabled = true;
        setMessage("Decrypting the local key backup…", "");
        try {
          await restoreKeyBackup(file);
          setMessage("Keys restored in this browser. Keep the displayed private keys secret.", "success");
        } catch (error) {
          if (error && error.name === "OperationError") {
            setMessage("Backup decryption failed. Check the passphrase and backup file.", "error");
          } else {
            setMessage(error instanceof Error ? error.message : "Could not restore the key backup.", "error");
          }
        } finally {
          backupPassphrase.value = "";
          backupPassphraseConfirm.value = "";
          keyBackupFile.value = "";
          restoreKeyBackupButton.disabled = false;
        }
      });

      downloadKeyBackupButton.addEventListener("click", async () => {
        const backupSecret = backupPassphrase.value;
        if (backupSecret.length < MIN_PASSPHRASE_LENGTH) {
          setMessage("Use a backup passphrase of at least 16 characters.", "error");
          backupPassphrase.focus();
          return;
        }
        if (backupSecret !== backupPassphraseConfirm.value) {
          setMessage("The backup passphrases do not match.", "error");
          backupPassphraseConfirm.focus();
          return;
        }
        downloadKeyBackupButton.disabled = true;
        setMessage("Encrypting the private keys for backup…", "");
        try {
          const kemPublic = requireLength(base64ToBytes(document.getElementById("kem-public-key").value), 1184, "The ML-KEM-768 public key");
          const kemPrivate = requireLength(base64ToBytes(document.getElementById("kem-private-key").value), 2400, "The ML-KEM-768 private key");
          const dsaPublic = requireLength(base64ToBytes(document.getElementById("dsa-public-key").value), 1952, "The ML-DSA-65 public key");
          const dsaPrivate = requireLength(base64ToBytes(document.getElementById("dsa-private-key").value), 4032, "The ML-DSA-65 private key");
          if (!equalBytes(pqLibrary.mlKem.getPublicKey(kemPrivate), kemPublic) ||
              !equalBytes(pqLibrary.mlDsa.getPublicKey(dsaPrivate), dsaPublic)) {
            throw new Error("The public and private keys do not match.");
          }
          const salt = crypto.getRandomValues(new Uint8Array(16));
          const iv = crypto.getRandomValues(new Uint8Array(12));
          const key = await deriveKey(backupSecret, salt, ITERATIONS);
          const keyData = encoder.encode(JSON.stringify({
            kemPublic: bytesToBase64(kemPublic),
            kemPrivate: bytesToBase64(kemPrivate),
            dsaPublic: bytesToBase64(dsaPublic),
            dsaPrivate: bytesToBase64(dsaPrivate)
          }));
          const ciphertext = await crypto.subtle.encrypt(
            {
              name: "AES-GCM",
              iv,
              additionalData: encoder.encode(KEY_BACKUP_FORMAT + ":" + ITERATIONS)
            },
            key,
            keyData
          );
          const envelope = {
            format: KEY_BACKUP_FORMAT,
            kdf: "PBKDF2-SHA-256",
            iterations: ITERATIONS,
            cipher: "AES-256-GCM",
            salt: bytesToBase64(salt),
            iv: bytesToBase64(iv),
            data: bytesToBase64(new Uint8Array(ciphertext))
          };
          const url = URL.createObjectURL(new Blob([JSON.stringify(envelope, null, 2)], { type: "application/json" }));
          const link = document.createElement("a");
          link.href = url;
          link.download = "palimpsest-encrypted-key-backup.json";
          document.body.appendChild(link);
          link.click();
          document.body.removeChild(link);
          window.setTimeout(() => URL.revokeObjectURL(url), 1000);
          setMessage("Encrypted backup downloaded. Store the file and its passphrase separately.", "success");
        } catch (error) {
          setMessage(error instanceof Error ? error.message : "Could not create the encrypted key backup.", "error");
        } finally {
          backupPassphrase.value = "";
          backupPassphraseConfirm.value = "";
          downloadKeyBackupButton.disabled = generatedKeys.hidden;
        }
      });

      actionButton.addEventListener("click", async () => {
        const operationMode = mode;
        const encrypting = isEncryptMode(operationMode);
        const postQuantum = isPqMode(operationMode);
        const text = source.value;
        const secret = passphrase.value;
        if (!text.trim()) {
          setMessage("Enter some text before continuing.", "error");
          source.focus();
          return;
        }
        if (!postQuantum && !secret) {
          setMessage("Enter a passphrase to continue.", "error");
          passphrase.focus();
          return;
        }
        if (!postQuantum && encrypting && secret.length < MIN_PASSPHRASE_LENGTH) {
          setMessage("Use a passphrase of at least 16 characters for new encryption.", "error");
          passphrase.focus();
          return;
        }
        if (postQuantum && (!pqKeyOne.value.trim() || !pqKeyTwo.value.trim())) {
          setMessage("Provide both required keys before continuing.", "error");
          (!pqKeyOne.value.trim() ? pqKeyOne : pqKeyTwo).focus();
          return;
        }
        if (!window.crypto || !window.crypto.subtle) {
          setMessage("Web Crypto is unavailable. Open this page on HTTPS or localhost in a supported browser.", "error");
          return;
        }

        actionButton.disabled = true;
        actionLabel.textContent = postQuantum
          ? (encrypting ? "Encrypting & signing…" : "Verifying & decrypting…")
          : (encrypting ? "Encrypting…" : "Decrypting…");
        setMessage(postQuantum
          ? (encrypting ? "Encapsulating a key and signing your message…" : "Verifying the sender's signature…")
          : (encrypting ? "Deriving your encryption key…" : "Checking your passphrase…"), "");
        try {
          if (postQuantum) {
            result.value = encrypting
              ? await encryptPqText(text, pqKeyOne.value, pqKeyTwo.value, pqLibrary)
              : await decryptPqText(text.trim(), pqKeyOne.value, pqKeyTwo.value, pqLibrary);
            setMessage(encrypting
              ? "Encrypted and signed. The recipient needs the matching ML-KEM private key and your trusted ML-DSA public key."
              : "Signature verified and text decrypted. Confirm the sender key fingerprint through a trusted channel.", "success");
          } else {
            result.value = encrypting
              ? await encryptText(text, secret)
              : await decryptText(text.trim(), secret);
            setMessage(encrypting
              ? "Encrypted successfully. Save the result and remember your passphrase."
              : "Decrypted successfully. Keep the recovered text somewhere safe.", "success");
          }
        } catch (error) {
          if (postQuantum && error && error.name === "OperationError" && !encrypting) {
            setMessage("The signature is valid, but decryption failed. Check the recipient's ML-KEM private key.", "error");
          } else if (!postQuantum && !encrypting && error && error.name === "OperationError") {
            setMessage("Decryption failed. Check your passphrase and make sure the encrypted text has not changed.", "error");
          } else {
            setMessage(error instanceof Error ? error.message : "Something went wrong while processing the text.", "error");
          }
          result.value = "";
        } finally {
          actionButton.disabled = false;
          actionLabel.textContent = isPqMode(mode)
            ? (isEncryptMode(mode) ? "Encrypt & sign" : "Verify & decrypt")
            : (isEncryptMode(mode) ? "Encrypt text" : "Decrypt text");
        }
      });
    })();
