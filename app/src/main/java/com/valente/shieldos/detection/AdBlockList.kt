package com.valente.shieldos.detection

object AdBlockList {
    val BLOCKED_DOMAINS: Set<String> = setOf(
        // Google Ads & Analytics
        "googleadservices.com", "doubleclick.net", "googlesyndication.com",
        "google-analytics.com", "analytics.google.com", "adservice.google.com",
        "pagead2.googlesyndication.com", "tpc.googlesyndication.com",
        "stats.g.doubleclick.net", "cm.g.doubleclick.net", "ad.doubleclick.net",
        "googletagservices.com", "googletagmanager.com", "g.doubleclick.net",
        "ade.googlesyndication.com", "ssl.google-analytics.com",
        "www.googletagmanager.com", "www.google-analytics.com",
        // Facebook / Meta tracking
        "graph.facebook.com", "an.facebook.com", "pixel.facebook.com",
        "connect.facebook.net", "staticxx.facebook.com",
        "fbcdn.net", "fbsbx.com", "fbevents.facebook.com",
        "www.facebook.com", "edge-mqtt.facebook.com", "b-graph.facebook.com",
        "edge-chat.facebook.com", "www.facebook.com",
        // Amazon ads
        "amazon-adsystem.com", "ads.amazon.com", "advertising.amazon.com",
        "aax.amazon-adsystem.com", "s.amazon-adsystem.com", "z-na.amazon-adsystem.com",
        "mads.amazon-adsystem.com", "fls-na.amazon-adsystem.com",
        // TikTok tracking
        "analytics.tiktok.com", "log.byteoversea.com", "log-va.tiktokv.com",
        "mon.musical.ly", "metrics.byteoversea.com", "log.tiktok.com",
        "ttwid.com", "ads.tiktok.com", "ad.tiktok.com",
        // Twitter/X ads
        "ads.twitter.com", "analytics.twitter.com", "static.ads-twitter.com",
        "platform.twitter.com", "syndication.twitter.com", "ads.x.com",
        // LinkedIn ads
        "ads.linkedin.com", "snap.licdn.com", "px.ads.linkedin.com",
        // Ad networks
        "pubmatic.com", "rubiconproject.com", "openx.net", "appnexus.com",
        "criteo.com", "criteo.net", "outbrain.com", "taboola.com",
        "moatads.com", "adnxs.com", "adsrvr.org",
        "ads.yahoo.com", "advertising.yandex.ru",
        "mopub.com", "admob.googlesyndication.com",
        "adf.ly", "adfly.com",
        // Scorecard / comScore
        "scorecardresearch.com", "quantserve.com", "bluekai.com",
        "demdex.net", "mookie1.com", "2mdn.net",
        "beacon.scorecardresearch.com",
        // AppNexus / Xandr
        "xandr.com", "ads.appnexus.com",
        // MediaMath
        "mediamath.com", "mathtag.com",
        // Quantcast
        "quantcast.com",
        // Lotame
        "lotame.com", "crwdcntrl.net",
        // Liveramp
        "liveramp.com", "rlcdn.com",
        // Adobe analytics
        "adobedtm.com", "omtrdc.net", "2o7.net",
        "adobedc.net", "sc.omtrdc.net",
        // Oracle/BlueKai
        "bkrtx.com", "bkdm.com",
        // Index Exchange
        "casalemedia.com", "indexww.com",
        // Sovrn
        "lijit.com", "sovrn.com",
        // Smart AdServer
        "smartadserver.com",
        // TripleLift
        "triplelift.com",
        // Yieldmo
        "yieldmo.com",
        // Verizon Media
        "oath.com",
        // Sizmek
        "sizmek.com", "serving-sys.com",
        // The Trade Desk
        "thetradedesk.com",
        // Conversant
        "conversantmedia.com", "emjcd.com",
        // Neustar
        "agkn.com",
        // Dstillery
        "dstillery.com",
        // Digital Turbine / Fyber
        "fyber.com", "inner-active.mobi",
        // Yandex
        "mc.yandex.ru", "metrika.yandex.ru", "counter.yadro.ru",
        // AdColony
        "adcolony.com",
        // Vungle
        "vungle.com",
        // IronSource
        "ironsrc.com", "ironsource.com",
        // Unity Ads
        "unityads.unity3d.com", "ads.unity3d.com",
        // Chartboost
        "chartboost.com",
        // InMobi
        "inmobi.com", "w.inmobi.com",
        // Smaato
        "smaato.com", "smaato.net",
        // Flurry Analytics
        "flurry.com", "data.flurry.com", "analytics.flurry.com",
        // Mixpanel
        "mixpanel.com", "api.mixpanel.com",
        // Amplitude
        "amplitude.com", "api.amplitude.com", "api2.amplitude.com",
        // Segment
        "segment.com", "segment.io", "api.segment.io",
        // Adjust
        "adjust.com", "app.adjust.com",
        // AppsFlyer
        "appsflyer.com", "t.appsflyer.com",
        // Branch.io
        "branch.io", "app.link",
        // Singular
        "singular.net", "s.singular.net",
        // Kochava
        "kochava.com", "control.kochava.com",
        // Braze
        "braze.com", "appboy.com",
        // Leanplum
        "leanplum.com",
        // CleverTap
        "clevertap.com",
        // Optimizely
        "optimizely.com", "cdn.optimizely.com",
        // Hotjar
        "hotjar.com", "static.hotjar.com",
        // FullStory
        "fullstory.com", "rs.fullstory.com",
        // Heap Analytics
        "heapanalytics.com",
        // Pendo
        "pendo.io", "cdn.pendo.io",
        // Intercom (ads/tracking parts)
        "widget.intercom.io",
        // HubSpot tracking
        "hs-scripts.com", "js.hs-scripts.com", "js.hubspotfeedback.com",
        // New Relic
        "bam.nr-data.net", "js-agent.newrelic.com",
        // Firebase analytics
        "app-measurement.com", "firebaselogging.googleapis.com",
        // Snapchat ads
        "sc-cdn.net", "ads.snapchat.com", "tr.snapchat.com",
        // Pinterest ads
        "ads.pinterest.com", "analytics.pinterest.com", "ct.pinterest.com",
        // Reddit ads
        "ads.reddit.com", "alb.reddit.com",
        // Spotify ads
        "ads.spotify.com", "audio-sp-lon12.spotifycdn.com",
        // DoubleVerify
        "doubleverify.com", "cdn.doubleverify.com",
        // Integral Ad Science
        "adsafeprotected.com",
        // Nielsen
        "imrworldwide.com",
        // Share / viral tracking
        "sharethis.com", "addthis.com", "addtoany.com",
        // Push notification ads
        "pushassist.com", "pushengage.com",
        // Affiliate trackers
        "clickbank.net", "jvzoo.com", "shareasale.com",
        // Miscellaneous trackers
        "springserve.com", "contextweb.com", "pulsepoint.com",
        "spotxchange.com", "spotx.tv",
        "turn.com",
        "advertising.com",
        "adtech.com",
        "yieldlab.net",
        "sharethrough.com",
        "revcontent.com",
        "mgid.com",
        "bidswitch.net",
        "servedby-buysellads.com",
        "buysellads.com",
        "carbonads.com",
        "buysellads.net",
        "adingo.jp",
        "microad.jp",
        "i-mobile.co.jp",
        "yads.c.yimg.jp",
        "analytics.yahoo.com",
        "sp.yimg.com",
        "ads.yimg.com",
        "atdmt.com",
        "xiti.com",
        "trafficjunky.net",
        "juicyads.com",
        "trafficfactory.biz",
        "clicksor.com",
        "popads.net",
        "propellerads.com",
        "bidvertiser.com",
        "clickadu.com",
        "tsyndicate.com",
        "ads3-adnow.com",
        "rtmark.net",
        "ad.yieldmanager.com",
        "yieldmanager.com",
        "yieldtraffic.com",
        "exponential.com",
        "tribalfusion.com",
        "burstmedia.com",
        "undertone.com",
        "videologygroup.com",
        "rhythmone.com",
        "1rx.io",
        "yume.com",
        "innovid.com",
        "brightroll.com",
        "videohub.tv",
        "springads.com",
        "reachlocal.com",
        "trafficleader.com",
        "clickbooth.com",
        "maxbounty.com",
        "peerfly.com",
        "neverblue.com",
        "w4.com",
        "cpalead.com",
        "cpagrip.com",
        "odigger.com",
        "offertoro.com",
        "advidi.com",
        "yeahmobi.com",
        "mobidea.com",
        "mobvista.com",
        "applovin.com",
        "startapp.com",
        "tapjoy.com",
        "leadbolt.com",
        "pollfish.com",
        "supersonic.com",
        "fyber.com",
        "mobilecore.com",
        "airpush.com",
        "adfonic.com",
        "millennialmedia.com",
        "mobclix.com",
        "mobfox.com",
        "smartlink.ero-advertising.com",
        "juicemobile.com",
        "buzzcity.com",
        "mobgold.com",
        "mobileadtrading.com",
        "where.com",
        "openmarket.com",
        "bango.com",
        "brightbid.com",
        "daisycon.com",
        "tradetracker.net",
        "zanox.com",
        "affilinet.com",
        "belboon.com",
        "webgains.com",
        "rakuten.com",
        "linkshare.com",
        "performancehorizon.com",
        "pepperjam.com",
        "impactradius.com",
        "cake.com",
        "hasoffers.com",
        "tune.com",
        "mobileapptracking.com",
        "mopub.com",
        "nexage.com",
        "millenialmedia.com",
        "mocean.mobi",
        "pontiflex.com",
        "brightroll.com",
        "admarvel.com",
        "amobee.com",
        "turnstile.tv",
        "beanstock.tv",
        "admotion.com",
        "admost.com",
        "startmag.it",
        "contextual.media.net",
        "media.net",
        "ads.media.net",
        "static.media.net",
        "ad.atdmt.com",
        "flex.msn.com",
        "rad.msn.com",
        "ads1.msn.com",
        "g.msn.com",
        "c.msn.com",
        "ads.msn.com",
        "bing.com",
        "bat.bing.com",
        "clarity.ms",
        "log.clarity.ms",
        "insights.hotjar.com",
        "script.hotjar.com",
        "vars.hotjar.com",
        "in.hotjar.com",
        "ask.hotjar.io",
        "chat-eu1.hotjar.com",
        "identify.hotjar.com",
        "metrics.hotjar.io",
        "surveys.hotjar.com",
        "vc.hotjar.io",
        "apxprogrammatic.com",
        "bidtheatre.com",
        "brightcom.com",
        "emxdgt.com",
        "getintent.com",
        "gumgum.com",
        "jivox.com",
        "lijit.com",
        "lkqd.net",
        "longtail.tv",
        "madhive.com",
        "minutemedia.com",
        "nexion.com",
        "nxs.com",
        "oddm.com",
        "openx.org",
        "opentag.com",
        "pgmediaserve.com",
        "playbuzz.com",
        "pubmatic.net",
        "screenin.tv",
        "simplaex.com",
        "ssp.yahoo.com",
        "targetspot.com",
        "terraembed.com",
        "unacast.com",
        "usemax.de",
        "vi.ai",
        "viant.com",
        "vidazoo.com",
        "voluumdsp.com",
        "widespace.com",
        "yad.yandex.ru",
        "an.yandex.ru",
        "bs.yandex.ru",
        "radar.cedexis.com",
        "click.simpleadslive.com",
        "pagefair.com",
        "pagefair.net",
        "tapad.com",
        "zeotap.com",
        "adobeaudience.com",
        "ensighten.com",
        "tealiumiq.com",
        "tags.tiqcdn.com",
        "cdn.tags.com",
        "nexusmods.com",
        "nr-data.net",
        "browserstack.com",
        "sessioncam.com",
        "contentsquare.net",
        "luckyorange.com",
        "visualwebsiteoptimizer.com",
        "vwo.com",
        "cdn.vwo.com",
        "dev.visualwebsiteoptimizer.com",
        "mouseflow.com",
        "mopinion.com",
        "qualtrics.com",
        "decibel.com",
        "smartlook.com",
        "userpilot.io",
        "appcues.com",
        "appcues.net",
        "walkme.com",
        "pendocdn.com",
        "pendo-io-static.storage.googleapis.com",
        "gaug.es",
        "clicky.com",
        "getclicky.com",
        "chartbeat.com",
        "chartbeat.net",
        "static.chartbeat.com",
        "ping.chartbeat.net",
        "csi.gstatic.com",
        "apis.google.com",
        "www.gstatic.com",
        "pagead.googlesyndication.com",
        "afsnt.google.com",
        "partnersb.googleadservices.com",
        "www.googleadservices.com",
        "googleads.g.doubleclick.net",
        "clickserve.dartsearch.net"
    )

    fun isBlocked(domain: String): Boolean {
        val lower = domain.lowercase().trimEnd('.')
        // Exact match
        if (BLOCKED_DOMAINS.contains(lower)) return true
        // Check parent domains (e.g. sub.doubleclick.net → doubleclick.net)
        var idx = lower.indexOf('.')
        while (idx != -1) {
            val parent = lower.substring(idx + 1)
            if (BLOCKED_DOMAINS.contains(parent)) return true
            idx = lower.indexOf('.', idx + 1)
        }
        return false
    }

    fun isInCategory(domain: String, category: String): Boolean = false
}
