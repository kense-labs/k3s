---- MODULE SecretEncryptionAtRest ----
\* sync: ddc5a0a1f0af
\* Promises:
\*  1. NoPlaintextPersisted: SQLite k3s_secrets never stores plaintext Secret bytes;
\*     only k3s:enc:v1 envelopes pass config_ctx::secret_create_encrypted and key rotation
\*     (config_ctx::secret_create_encrypted + enterprise_service::cmd_rotate_secret_encryption).
\*  2. TamperAlwaysRejected: Any tampered envelope fails constant-time HMAC-SHA256
\*     verification before decryption (secret_cipher::decrypt_secret).
\*  3. WrongKeyRejected: Decryption with a mismatched master key or key_id never succeeds
\*     even across online key rotation (secret_cipher::decrypt_secret).
\*  4. DecryptMatchesPlaintext: Whenever decryption returns ok, the recovered value
\*     equals the original plaintext under the authentic key and untampered envelope
\*     (secret_cipher::encrypt_secret + decrypt_secret + cmd_rotate_secret_encryption).

EXTENDS Naturals

CONSTANTS Keys, KeyIds, Plaintexts

\* anchor storedFormat: src/domain/config_ctx.k:123@ddc5a0a1f0af
\* anchor storedPlaintext: src/infrastructure/secret_cipher.k:66@ddc5a0a1f0af
\* anchor storedKey: src/infrastructure/secret_cipher.k:66@ddc5a0a1f0af
\* anchor storedKeyId: src/infrastructure/secret_cipher.k:12@ddc5a0a1f0af
\* anchor tampered: model-only — models bit-flip tampering of SQLite ciphertext or MAC on disk
\* anchor rotated: src/application/enterprise_service.k:942@ddc5a0a1f0af
\* anchor lastDecryptStatus: src/infrastructure/secret_cipher.k:110@ddc5a0a1f0af
\* anchor lastDecryptKey: src/infrastructure/secret_cipher.k:110@ddc5a0a1f0af
\* anchor lastDecryptKeyId: src/infrastructure/secret_cipher.k:168@ddc5a0a1f0af
\* anchor lastDecryptVal: src/infrastructure/secret_cipher.k:168@ddc5a0a1f0af
\* anchor checkedCount: model-only — bounds decrypt probes so state space terminates cleanly
\* anchor diskKey: model-only — storedKey denotes the logical DEK, not disk bytes
\* anchor access: model-only — outcome of authenticating the external wrapping key
VARIABLES diskKey, access, storedFormat, storedPlaintext, storedKey, storedKeyId, tampered, rotated,
          lastDecryptStatus, lastDecryptKey, lastDecryptKeyId, lastDecryptVal, checkedCount

vars == <<diskKey, access, storedFormat, storedPlaintext, storedKey, storedKeyId, tampered, rotated,
          lastDecryptStatus, lastDecryptKey, lastDecryptKeyId, lastDecryptVal, checkedCount>>

Init ==
    /\ diskKey = "none" /\ access = "none"
    /\ storedFormat = "none"
    /\ storedPlaintext = "NONE"
    /\ storedKey = "NONE"
    /\ storedKeyId = "NONE"
    /\ tampered = FALSE
    /\ rotated = FALSE
    /\ lastDecryptStatus = "idle"
    /\ lastDecryptKey = "NONE"
    /\ lastDecryptKeyId = "NONE"
    /\ lastDecryptVal = "NONE"
    /\ checkedCount = 0

\* anchor EncryptAndPersist: src/application/apiserver_service.k:1109-1145@ddc5a0a1f0af
EncryptAndPersist(k, kid, pt) ==
    /\ storedFormat = "none"
    /\ storedFormat' = "encrypted"
    /\ diskKey' = "wrapped" /\ access' = "none"
    /\ storedPlaintext' = pt
    /\ storedKey' = k
    /\ storedKeyId' = kid
    /\ tampered' = FALSE
    /\ UNCHANGED <<rotated, lastDecryptStatus, lastDecryptKey, lastDecryptKeyId, lastDecryptVal, checkedCount>>

\* anchor RotateSecretKey: src/application/enterprise_service.k:942-984@ddc5a0a1f0af
RotateSecretKey(newK, newKid) ==
    /\ storedFormat = "encrypted"
    /\ ~tampered
    /\ ~rotated
    /\ (newK /= storedKey \/ newKid /= storedKeyId)
    /\ storedKey' = newK
    /\ storedKeyId' = newKid
    /\ storedFormat' = "encrypted"
    /\ diskKey' = "wrapped" /\ access' = "none"
    /\ rotated' = TRUE
    /\ lastDecryptStatus' = "idle"
    /\ lastDecryptVal' = "NONE"
    /\ UNCHANGED <<storedPlaintext, tampered, lastDecryptKey, lastDecryptKeyId, checkedCount>>

\* anchor RejectUnencryptedWrite: src/domain/config_ctx.k:123-126@ddc5a0a1f0af
RejectUnencryptedWrite ==
    /\ UNCHANGED <<diskKey,access>>
    /\ storedFormat = "none"
    /\ checkedCount = 0
    /\ checkedCount' = 1
    /\ UNCHANGED <<storedFormat, storedPlaintext, storedKey, storedKeyId, tampered, rotated, lastDecryptStatus, lastDecryptKey, lastDecryptKeyId, lastDecryptVal>>

\* anchor TamperDiskEnvelope: model-only — adversary mutates ciphertext/MAC bytes in SQLite
TamperDiskEnvelope ==
    /\ UNCHANGED <<diskKey,access>>
    /\ storedFormat = "encrypted"
    /\ ~tampered
    /\ tampered' = TRUE
    /\ lastDecryptStatus' = "idle"
    /\ lastDecryptVal' = "NONE"
    /\ UNCHANGED <<storedFormat, storedPlaintext, storedKey, storedKeyId, rotated, lastDecryptKey, lastDecryptKeyId, checkedCount>>

\* anchor DecryptAttempt: src/infrastructure/secret_cipher.k:110-165@ddc5a0a1f0af
DecryptAttempt(k, kid, supplied) ==
    /\ access' = supplied /\ UNCHANGED diskKey
    /\ storedFormat = "encrypted"
    /\ checkedCount < 2
    /\ lastDecryptKey' = k
    /\ lastDecryptKeyId' = kid
    /\ checkedCount' = checkedCount + 1
    /\ IF ~tampered /\ k = storedKey /\ kid = storedKeyId /\ supplied = "correct"
       THEN /\ lastDecryptStatus' = "ok"
            /\ lastDecryptVal' = storedPlaintext
       ELSE /\ lastDecryptStatus' = "rejected"
            /\ lastDecryptVal' = "NONE"
    /\ UNCHANGED <<storedFormat, storedPlaintext, storedKey, storedKeyId, tampered, rotated>>

\* anchor Done: model-only — encryption, rotation, tampering, and decrypt probes completed
Done ==
    /\ storedFormat = "encrypted"
    /\ checkedCount = 2
    /\ UNCHANGED vars

Next ==
    \/ \E k \in Keys, kid \in KeyIds, pt \in Plaintexts : EncryptAndPersist(k, kid, pt)
    \/ \E k \in Keys, kid \in KeyIds : RotateSecretKey(k, kid)
    \/ RejectUnencryptedWrite
    \/ TamperDiskEnvelope
    \/ \E k \in Keys, kid \in KeyIds, supplied \in {"correct","wrong","missing"} : DecryptAttempt(k, kid, supplied)
    \/ Done

Spec == Init /\ [][Next]_vars

NoPlaintextPersisted == storedFormat \in {"none", "encrypted"}
TamperAlwaysRejected == tampered => (lastDecryptStatus /= "ok")
WrongKeyRejected == (lastDecryptStatus = "ok") => (lastDecryptKey = storedKey /\ lastDecryptKeyId = storedKeyId)
DecryptMatchesPlaintext == (lastDecryptStatus = "ok") => (lastDecryptVal = storedPlaintext /\ ~tampered)
WrappedOnly == storedFormat = "encrypted" => diskKey = "wrapped"
ExternalRequired == lastDecryptStatus = "ok" => access = "correct"
====
