package com.valente.shieldos.service

import android.app.NotificationChannel
import android.app.NotificationManager
import android.content.Context
import android.os.Build
import android.service.notification.NotificationListenerService
import android.service.notification.StatusBarNotification
import androidx.core.app.NotificationCompat
import androidx.preference.PreferenceManager

class PhishingScanner : NotificationListenerService() {

    companion object {
        val PHISHING_DOMAINS = setOf(
            "phishing-site.com", "malware-download.net", "fake-paypal.com",
            "secure-login-verify.com", "account-suspended.info", "verify-identity.net",
            "bank-secure.net", "password-reset-now.com", "login-verify-account.com",
            "apple-id-locked.com", "amazon-security-alert.com", "paypal-secure.info",
            "google-account-verify.net", "facebook-login-secure.com", "netflix-billing.info",
            "microsoft-verify.net", "irs-refund-claim.com", "usps-package-delivery.info",
            "fedex-tracking-secure.com", "dhl-delivery-confirm.com", "crypto-wallet-secure.com",
            "bitcoin-double.net", "eth-airdrop-claim.com", "nft-claim-free.com",
            "metamask-verify.net", "coinbase-secure-login.com", "binance-verify-account.com",
            "kraken-security.info", "support-apple-id.com", "myapple-account.com",
            "icloud-verify.net", "signin-google.com", "accounts-google-verify.com",
            "gmail-security-alert.net", "amazon-prime-renew.com", "amazon-account-suspended.info",
            "amaz0n-login.com", "paypa1.com", "paypal-service.info", "paypall-secure.com",
            "chase-bank-verify.com", "bankofamerica-secure.net", "wells-fargo-alert.com",
            "citi-bank-login.com", "discover-card-verify.com", "capital-one-secure.net",
            "netflix-account-hold.com", "spotify-billing-update.com", "disney-plus-verify.com",
            "covid-relief-fund.com", "government-stimulus.info", "irs-tax-refund.net",
            "social-security-verify.com", "medicare-update.info", "va-benefits-claim.com",
            "lottery-winner-claim.com", "sweepstakes-prize.net", "free-gift-card.info",
            "exploit-kit.net", "ransomware-download.com", "keylogger-install.net",
            "phish-kit.net", "credential-harvest.com", "account-takeover.info",
            "identity-theft.net", "social-engineer.com", "smishing-text.net",
            "lookalike-domain.net", "login-secure-now.info", "verify-now-urgent.net",
            "action-required-account.com", "suspended-account-reactivate.info",
            "update-payment.com", "billing-failed-update.info", "subscription-expired.net",
            "renew-now-secure.com", "flash-player-update.com", "java-update-required.net",
            "antivirus-alert.com", "virus-detected-scan.net", "computer-infected.info",
            "tech-support-call.com", "microsoft-error-code.net", "windows-defender-alert.info",
            "click-reward.com", "win-prize.info", "work-from-home-earn.net",
            "pharmacy-cheap.com", "meds-no-prescription.info", "redirect-secure.com",
            "tracking-pixel.net", "ad-click-fraud.net", "malvertise.com",
            "trojan-inject.info", "spyware-silent.com", "rootkit-install.info",
            "vishing-call.info", "qr-phish.com", "typosquat-domain.info",
            "homoglyph-attack.com", "unicode-spoof.info", "bitly-redirect.info",
            "shortened-url-phish.com", "confirm-identity-now.net", "browser-update-now.info"
        )
    }

    private val urlRegex = Regex("https?://([^/\\s?#]+)")

    override fun onNotificationPosted(sbn: StatusBarNotification) {
        val prefs = PreferenceManager.getDefaultSharedPreferences(this)
        if (!prefs.getBoolean("phishing_scanner_enabled", true)) return

        val extras = sbn.notification?.extras ?: return
        val text = buildString {
            extras.getCharSequence("android.title")?.let { append(it) }
            append(" ")
            extras.getCharSequence("android.text")?.let { append(it) }
        }

        val appName = try {
            packageManager.getApplicationLabel(
                packageManager.getApplicationInfo(sbn.packageName, 0)
            ).toString()
        } catch (e: Exception) { sbn.packageName }

        for (match in urlRegex.findAll(text)) {
            val domain = match.groupValues[1].lowercase().trimEnd('.')
            val baseDomain = domain.split(".").takeLast(2).joinToString(".")
            if (domain in PHISHING_DOMAINS || baseDomain in PHISHING_DOMAINS) {
                try { cancelNotification(sbn.key) } catch (e: Exception) {}
                showPhishingAlert(appName, domain)
                return
            }
        }
    }

    private fun showPhishingAlert(appName: String, domain: String) {
        val nm = getSystemService(Context.NOTIFICATION_SERVICE) as NotificationManager
        val channelId = "phishing_alerts"
        if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.O) {
            val ch = NotificationChannel(channelId, "Phishing Alerts", NotificationManager.IMPORTANCE_HIGH)
            nm.createNotificationChannel(ch)
        }

        // v10.0.0: Notification content suppression — show generic public version on lockscreen
        val prefs = getSharedPreferences("shield_prefs", Context.MODE_PRIVATE)
        val suppressContent = prefs.getBoolean("hide_notification_content", true)

        val publicVersion = if (suppressContent) {
            NotificationCompat.Builder(this, channelId)
                .setSmallIcon(android.R.drawable.ic_dialog_alert)
                .setContentTitle("Templar Shield Alert")
                .setContentText("Security alert detected")
                .build()
        } else null

        val builder = NotificationCompat.Builder(this, channelId)
            .setSmallIcon(android.R.drawable.ic_dialog_alert)
            .setContentTitle("Phishing attempt blocked")
            .setContentText(if (suppressContent) "Threat blocked (${1} alert)" else "Blocked from $appName: $domain")
            .setPriority(NotificationCompat.PRIORITY_HIGH)
            .setVisibility(if (suppressContent) NotificationCompat.VISIBILITY_SECRET else NotificationCompat.VISIBILITY_PRIVATE)
            .setAutoCancel(true)

        if (publicVersion != null) {
            builder.setPublicVersion(publicVersion)
        }

        nm.notify(System.currentTimeMillis().toInt(), builder.build())
    }

    override fun onNotificationRemoved(sbn: StatusBarNotification) {}
}
