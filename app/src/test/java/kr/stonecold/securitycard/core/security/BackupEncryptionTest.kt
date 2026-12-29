package kr.stonecold.securitycard.core.security

import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertThrows
import org.junit.Assert.assertTrue
import org.junit.Test

class BackupEncryptionTest {
    @Test fun roundTripAndRandomizedCiphertext() {
        val plaintext = "[{\"name\":\"secret\"}]"
        val first = BackupEncryption.encrypt(plaintext, "password123".toCharArray())
        val second = BackupEncryption.encrypt(plaintext, "password123".toCharArray())
        assertTrue(BackupEncryption.isEncrypted(first))
        assertFalse(first.contains("secret"))
        assertFalse(first == second)
        assertEquals(plaintext, BackupEncryption.decrypt(first, "password123".toCharArray()))
        assertThrows(Exception::class.java) { BackupEncryption.decrypt(first, "incorrect".toCharArray()) }
        assertFalse(BackupEncryption.isEncrypted(plaintext))
    }
}
