package app.ashleaf.tor

/**
 * Built-in bridges (A27/C4). There is no manual entry (rule 5), and bridges are not fetched from the network
 * (no Moat). The app never connects to the Tor network directly.
 *
 * Source (the same as in the Tor Browser 17.0a1 build, tor-browser-build `projects/moat-settings`):
 * gitlab.torproject.org/tpo/anti-censorship/rdsys-admin, commit
 * 691bae90012b4fea3b8992ba47152aee36871503, `conf/builtin.json`, 2 345 bytes,
 * SHA-256 36b3ec1225958349b524938c81a79de5fdd16b948bdaeae3b89bf6cb6bd00fea (downloaded 2026-12-07).
 * Only `obfs4` and `snowflake` included as is; `meek`/`meek-azure` left out.
 *
 * SECURITY-REVIEW:
 * - The Snowflake ICE lists contain no Google STUN servers (C4); a test checks this.
 *   A STUN server sees the device's public IP address (Snowflake's WebRTC design, residual risk U4.4).
 * - Public obfs4 bridges are known to a state actor (residual risk U4.4).
 * - Updated only with a new app version; the source and hash are recorded here.
 */
object Bridges {
    const val OBFS4_TRANSPORT = "obfs4"
    const val SNOWFLAKE_TRANSPORT = "snowflake"

    val OBFS4 = listOf(
        "obfs4 37.218.245.14:38224 D9A82D2F9C2F65A18407B1D2B764F130847F8B5D cert=bjRaMrr1BRiAW8IE9U5z27fQaYgOhX1UCmOpg2pFpoMvo6ZgQMzLsaTzzQNTlm7hNcb+Sg iat-mode=0",
        "obfs4 209.148.46.65:443 74FAD13168806246602538555B5521A0383A1875 cert=ssH+9rP8dG2NLDN2XuFw63hIO/9MNNinLmxQDpVa+7kTOa9/m+tGWT1SmSYpQ9uTBGa6Hw iat-mode=0",
        "obfs4 146.57.248.225:22 10A6CD36A537FCE513A322361547444B393989F0 cert=K1gDtDAIcUfeLqbstggjIw2rtgIKqdIhUlHp82XRqNSq/mtAjp1BIC9vHKJ2FAEpGssTPw iat-mode=0",
        "obfs4 45.145.95.6:27015 C5B7CD6946FF10C5B3E89691A7D3F2C122D2117C cert=TD7PbUO0/0k6xYHMPW3vJxICfkMZNdkRrb63Zhl5j9dW3iRGiCx0A7mPhe5T2EDzQ35+Zw iat-mode=0",
        "obfs4 51.222.13.177:80 5EDAC3B810E12B01F6FD8050D2FD3E277B289A08 cert=2uplIpLQ0q9+0qMFrK5pkaYRDOe460LL9WHBvatgkuRr/SL31wBOEupaMMJ6koRE6Ld0ew iat-mode=0",
        "obfs4 212.83.43.95:443 BFE712113A72899AD685764B211FACD30FF52C31 cert=ayq0XzCwhpdysn5o0EyDUbmSOx3X/oTEbzDMvczHOdBJKlvIdHHLJGkZARtT4dcBFArPPg iat-mode=1",
        "obfs4 212.83.43.74:443 39562501228A4D5E27FCA4C0C81A01EE23AE3EE4 cert=PBwr+S8JTVZo6MPdHnkTwXJPILWADLqfMGoVvhZClMq/Urndyd42BwX9YFJHZnBB3H0XCw iat-mode=1",
    )

    val SNOWFLAKE = listOf(
        "snowflake 192.0.2.3:80 2B280B23E1107BB62ABFC40DDCC8824814F80A72 fingerprint=2B280B23E1107BB62ABFC40DDCC8824814F80A72 url=https://1098762253.rsc.cdn77.org/ fronts=app.datapacket.com,www.datapacket.com ice=stun:stun.epygi.com:3478,stun:stun.uls.co.za:3478,stun:stun.voipgate.com:3478,stun:stun.mixvoip.com:3478,stun:stun.telnyx.com:3478,stun:stun.hot-chilli.net:3478,stun:stun.fitauto.ru:3478,stun:stun.m-online.net:3478 utls-imitate=hellorandomizedalpn",
        "snowflake 192.0.2.4:80 8838024498816A039FCBBAB14E6F40A0843051FA fingerprint=8838024498816A039FCBBAB14E6F40A0843051FA url=https://1098762253.rsc.cdn77.org/ fronts=app.datapacket.com,www.datapacket.com ice=stun:stun.epygi.com:3478,stun:stun.uls.co.za:3478,stun:stun.voipgate.com:3478,stun:stun.mixvoip.com:3478,stun:stun.telnyx.com:3478,stun:stun.hot-chilli.net:3478,stun:stun.fitauto.ru:3478,stun:stun.m-online.net:3478 utls-imitate=hellorandomizedalpn",
    )

    /** Snowflake first (harder to detect), Tor picks a working one. */
    val ALL: List<String> = SNOWFLAKE + OBFS4

    /** `ClientTransportPlugin` value for the IPtProxy loopback SOCKS listener (no `exec`). */
    fun plugin(transport: String, port: Int): String {
        require(transport == OBFS4_TRANSPORT || transport == SNOWFLAKE_TRANSPORT)
        require(port in 1..65535)
        return "$transport socks5 127.0.0.1:$port"
    }
}
