package app.ashleaf.net

import app.ashleaf.storage.KeystoreKeys

/**
 * A36: handshake keys from the Android Keystore. K_dev signs; a fresh attestation key is created
 * in StrongBox (mandatory in release, `StrongBoxPolicy`) and deleted right after reading the chain.
 */
object KeystoreDeviceKeys : DeviceKeys {
    override fun sign(message: ByteArray): ByteArray = KeystoreKeys.deviceSign(message)

    override fun handshakeChain(challenge: ByteArray): ByteArray = KeystoreKeys.handshakeChain(challenge)
}
