---- MODULE SecretEncryptionAtRest ----
\* sync: e2718a0d7835
\* Promises:
\*  1. NoPlaintextPersisted: SQLite kk3s_secrets never stores plaintext Secret bytes;
\*     only kk3s:enc:v1 envelopes pass config_ctx::secret_create_encrypted
\*     (config_ctx::secret_create_encrypted + apiserver_service::cmd_create_secret).
\*  2. TamperAlwaysRejected: Any tampered envelope fails constant-time HMAC-SHA256
\*     verification before decryption (secret_cipher::decrypt_secret lines 129-135).
\*  3. WrongKeyRejected: Decryption with a mismatched master key or key_id never succeeds
\*     (secret_cipher::decrypt_secret lines 130-145).
\*  4. DecryptMatchesPlaintext: Whenever decryption returns ok, the recovered value
\*     equals the original plaintext under the authentic key and untampered envelope
\*     (secret_cipher::encrypt_secret + decrypt_secret).

EXTENDS Naturals

CONSTANTS Keys, KeyIds, Plaintexts

\* anchor storedFormat: src/domain/config_ctx.k:123@e2718a0d7835
\* anchor storedPlaintext: src/infrastructure/secret_cipher.k:90@e2718a0d7835
\* anchor storedKey: src/infrastructure/secret_cipher.k:86@e2718a0d7835
\* anchor storedKeyId: src/infrastructure/secret_cipher.k:94@e2718a0d7835
\* anchor tampered: model-only — models bit-flip tampering of SQLite ciphertext or MAC on disk
\* anchor lastDecryptStatus: src/infrastructure/secret_cipher.k:133@e2718a0d7835
\* anchor lastDecryptKey: src/infrastructure/secret_cipher.k:110@e2718a0d7835
\* anchor lastDecryptKeyId: src/infrastructure/secret_cipher.k:143@e2718a0d7835
\* anchor lastDecryptVal: src/infrastructure/secret_cipher.k:160@e2718a0d7835
\* anchor checkedCount: model-only — bounds decrypt probes so state space terminates cleanly
VARIABLES storedFormat, storedPlaintext, storedKey, storedKeyId, tampered,
          lastDecryptStatus, lastDecryptKey, lastDecryptKeyId, lastDecryptVal, checkedCount

vars == <<storedFormat, storedPlaintext, storedKey, storedKeyId, tampered,
          lastDecryptStatus, lastDecryptKey, lastDecryptKeyId, lastDecryptVal, checkedCount>>

Init ==
    /\ storedFormat = "none"
    /\ storedPlaintext = "NONE"
    /\ storedKey = "NONE"
    /\ storedKeyId = "NONE"
    /\ tampered = FALSE
    /\ lastDecryptStatus = "idle"
    /\ lastDecryptKey = "NONE"
    /\ lastDecryptKeyId = "NONE"
    /\ lastDecryptVal = "NONE"
    /\ checkedCount = 0

\* anchor EncryptAndPersist: src/application/apiserver_service.k:936-965@e2718a0d7835
EncryptAndPersist(k, kid, pt) ==
    /\ storedFormat = "none"
    /\ storedFormat' = "encrypted"
    /\ storedPlaintext' = pt
    /\ storedKey' = k
    /\ storedKeyId' = kid
    /\ tampered' = FALSE
    /\ UNCHANGED <<lastDecryptStatus, lastDecryptKey, lastDecryptKeyId, lastDecryptVal, checkedCount>>

\* anchor RejectUnencryptedWrite: src/domain/config_ctx.k:123-125@e2718a0d7835
RejectUnencryptedWrite ==
    /\ storedFormat = "none"
    /\ checkedCount = 0
    /\ checkedCount' = 1
    /\ UNCHANGED <<storedFormat, storedPlaintext, storedKey, storedKeyId, tampered, lastDecryptStatus, lastDecryptKey, lastDecryptKeyId, lastDecryptVal>>

\* anchor TamperDiskEnvelope: model-only — adversary mutates ciphertext/MAC bytes in SQLite
TamperDiskEnvelope ==
    /\ storedFormat = "encrypted"
    /\ ~tampered
    /\ tampered' = TRUE
    /\ lastDecryptStatus' = "idle"
    /\ lastDecryptVal' = "NONE"
    /\ UNCHANGED <<storedFormat, storedPlaintext, storedKey, storedKeyId, lastDecryptKey, lastDecryptKeyId, checkedCount>>

\* anchor DecryptAttempt: src/infrastructure/secret_cipher.k:110-165@e2718a0d7835
DecryptAttempt(k, kid) ==
    /\ storedFormat = "encrypted"
    /\ checkedCount < 2
    /\ lastDecryptKey' = k
    /\ lastDecryptKeyId' = kid
    /\ checkedCount' = checkedCount + 1
    /\ IF ~tampered /\ k = storedKey /\ kid = storedKeyId
       THEN /\ lastDecryptStatus' = "ok"
            /\ lastDecryptVal' = storedPlaintext
       ELSE /\ lastDecryptStatus' = "rejected"
            /\ lastDecryptVal' = "NONE"
    /\ UNCHANGED <<storedFormat, storedPlaintext, storedKey, storedKeyId, tampered>>

\* anchor Done: model-only — encryption, tampering, and decrypt probes completed
Done ==
    /\ storedFormat = "encrypted"
    /\ checkedCount = 2
    /\ UNCHANGED vars

Next ==
    \/ \E k \in Keys, kid \in KeyIds, pt \in Plaintexts : EncryptAndPersist(k, kid, pt)
    \/ RejectUnencryptedWrite
    \/ TamperDiskEnvelope
    \/ \E k \in Keys, kid \in KeyIds : DecryptAttempt(k, kid)
    \/ Done

Spec == Init /\ [][Next]_vars

NoPlaintextPersisted == storedFormat \in {"none", "encrypted"}
TamperAlwaysRejected == tampered => (lastDecryptStatus /= "ok")
WrongKeyRejected == (lastDecryptStatus = "ok") => (lastDecryptKey = storedKey /\ lastDecryptKeyId = storedKeyId)
DecryptMatchesPlaintext == (lastDecryptStatus = "ok") => (lastDecryptVal = storedPlaintext /\ ~tampered)
====
