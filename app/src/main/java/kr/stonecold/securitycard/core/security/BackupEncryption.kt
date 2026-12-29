package kr.stonecold.securitycard.core.security

import kotlinx.serialization.Serializable
import kotlinx.serialization.json.Json
import java.security.SecureRandom
import java.util.Base64
import javax.crypto.Cipher
import javax.crypto.SecretKeyFactory
import javax.crypto.spec.GCMParameterSpec
import javax.crypto.spec.PBEKeySpec
import javax.crypto.spec.SecretKeySpec

@Serializable
private data class EncryptedBackup(
    val format: String = "securitycard-encrypted-backup",
    val version: Int = 1,
    val iterations: Int = 600_000,
    val salt: String,
    val nonce: String,
    val ciphertext: String,
)

object BackupEncryption {
    private const val ITERATIONS = 600_000
    private val random = SecureRandom()
    private val json = Json { encodeDefaults = true }
    private fun key(password: CharArray, salt: ByteArray, iterations: Int): SecretKeySpec {
        val spec = PBEKeySpec(password, salt, iterations, 256)
        return try { SecretKeySpec(SecretKeyFactory.getInstance("PBKDF2WithHmacSHA256").generateSecret(spec).encoded, "AES") }
        finally { spec.clearPassword() }
    }
    fun encrypt(plaintext: String, password: CharArray): String {
        require(password.isNotEmpty())
        val salt = ByteArray(16).also(random::nextBytes)
        val nonce = ByteArray(12).also(random::nextBytes)
        val cipher = Cipher.getInstance("AES/GCM/NoPadding")
        cipher.init(Cipher.ENCRYPT_MODE, key(password, salt, ITERATIONS), GCMParameterSpec(128, nonce))
        val encoder = Base64.getEncoder()
        return json.encodeToString(EncryptedBackup(salt = encoder.encodeToString(salt), nonce = encoder.encodeToString(nonce), ciphertext = encoder.encodeToString(cipher.doFinal(plaintext.toByteArray(Charsets.UTF_8)))))
    }
    fun isEncrypted(content: String): Boolean = runCatching {
        Json.parseToJsonElement(content).let { it is kotlinx.serialization.json.JsonObject && (it["format"] as? kotlinx.serialization.json.JsonPrimitive)?.content == "securitycard-encrypted-backup" }
    }.getOrDefault(false)
    fun decrypt(content: String, password: CharArray): String {
        val envelope = Json.decodeFromString<EncryptedBackup>(content)
        require(envelope.format == "securitycard-encrypted-backup" && envelope.version == 1 && envelope.iterations == ITERATIONS)
        val decoder = Base64.getDecoder()
        val salt = decoder.decode(envelope.salt).also { require(it.size == 16) }
        val nonce = decoder.decode(envelope.nonce).also { require(it.size == 12) }
        val cipher = Cipher.getInstance("AES/GCM/NoPadding")
        cipher.init(Cipher.DECRYPT_MODE, key(password, salt, envelope.iterations), GCMParameterSpec(128, nonce))
        return cipher.doFinal(decoder.decode(envelope.ciphertext)).toString(Charsets.UTF_8)
    }
}
