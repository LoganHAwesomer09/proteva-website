// Decides whether a looked-up hostname is blocked. Blocking at the address level breaks
// the whole site, so this only blocks names on a scam list (plus Proteva's test name),
// and never blocks the large companies and platforms that scammers abuse but do not own.
//
// The look-alike rules used for text messages (assets/links-core.js) are not used here:
// real company services use names like "amazon-adsystem.com" or "cdninstagram.com" that
// those rules would flag, and blocking them would break apps on the phone.

export const TEST_HOST = 'scam-test.getproteva.com';

// Whole domains that are never blocked, including every subdomain. Phishing pages on
// these (for example a scam page on sites.google.com) are left to the scam checker.
const NEVER_BLOCK = [
  'getproteva.com', 'vercel.app', 'supabase.co', 'quad9.net',
  'apple.com', 'icloud.com', 'icloud-content.com', 'apple-cloudkit.com', 'mzstatic.com', 'cdn-apple.com', 'aaplimg.com', 'apple-dns.net', 'apple.news', 'me.com',
  'google.com', 'googleapis.com', 'gstatic.com', 'googleusercontent.com', 'googlevideo.com', 'gvt1.com', 'gvt2.com', 'youtube.com', 'ytimg.com', 'gmail.com', 'goo.gl', 'g.co', 'forms.gle', 'google-analytics.com', 'googletagmanager.com', 'doubleclick.net',
  'microsoft.com', 'microsoftonline.com', 'live.com', 'office.com', 'office.net', 'outlook.com', 'sharepoint.com', 'onedrive.com', '1drv.ms', 'msn.com', 'bing.com', 'windows.net', 'azureedge.net', 'skype.com',
  'amazon.com', 'amazonaws.com', 'amazon-adsystem.com', 'media-amazon.com', 'ssl-images-amazon.com', 'cloudfront.net', 'amzn.to', 'a2z.com',
  'facebook.com', 'fbcdn.net', 'fb.com', 'meta.com', 'instagram.com', 'cdninstagram.com', 'whatsapp.com', 'whatsapp.net', 'wa.me', 'messenger.com',
  'paypal.com', 'paypalobjects.com', 'paypal.me', 'venmo.com', 'zellepay.com', 'cash.app', 'squareup.com',
  'chase.com', 'wellsfargo.com', 'bankofamerica.com', 'citi.com', 'capitalone.com', 'americanexpress.com', 'usbank.com', 'discover.com',
  'netflix.com', 'nflxvideo.net', 'nflximg.net', 'spotify.com', 'hulu.com', 'disneyplus.com',
  'usps.com', 'ups.com', 'fedex.com', 'dhl.com', 'irs.gov', 'ssa.gov', 'medicare.gov', 'login.gov',
  'walmart.com', 'costco.com', 'target.com', 'ebay.com', 'bestbuy.com',
  'verizon.com', 't-mobile.com', 'att.com', 'xfinity.com', 'comcast.net',
  'twitter.com', 'x.com', 'twimg.com', 'linkedin.com', 'pinterest.com', 'reddit.com', 'tiktok.com', 'snapchat.com', 'zoom.us',
  'dropbox.com', 'docusign.com', 'docusign.net', 'adobe.com', 'cloudflare.com', 'akamaihd.net', 'akamaized.net', 'edgekey.net', 'edgesuite.net', 'fastly.net', 'github.com', 'githubusercontent.com', 'wikipedia.org', 'wikimedia.org', 'archive.org',
  // Shared parts that many real websites load: news pages, forms, payments, fonts and ads.
  // The public list has named some of these by mistake (December 2026: cdn.ampproject.org,
  // cdn.jotfor.ms, d.agkn.com and Microsoft and DocuSign sign-in hosts).
  'ampproject.org', 'ampproject.net', 'jotfor.ms', 'jotform.com', 'agkn.com', 'msa.trafficmanager.net', 'akadns.net', 'akamai.net', 'auth.formstack.com',
  'jsdelivr.net', 'unpkg.com', 'cdnjs.com', 'jquery.com', 'bootstrapcdn.com', 'fontawesome.com', 'typekit.net', 'recaptcha.net', 'ggpht.com', 'android.com', 'gravatar.com', 'wp.com', 'wixstatic.com', 'parastorage.com', 'squarespace-cdn.com', 'shopify.com', 'shopifycdn.com', 'shop.app', 'stripe.com', 'stripe.network', 'braintreegateway.com', 'klarna.com', 'affirm.com',
  'googlesyndication.com', 'googleadservices.com', 'googletagservices.com', '2mdn.net', 'criteo.com', 'criteo.net', 'taboola.com', 'outbrain.com', 'adnxs.com', 'rubiconproject.com', 'pubmatic.com', 'casalemedia.com', 'openx.net', 'adsrvr.org', 'demdex.net', 'omtrdc.net', 'scorecardresearch.com', 'doubleverify.com', 'adsafeprotected.com',
  // Link shorteners. Blocking one breaks every link made with it; the scam website a bad
  // short link leads to is still blocked by its own name.
  'bit.ly', 'tinyurl.com', 't.co', 'youtu.be', 'lnkd.in', 'ow.ly', 'buff.ly', 'fb.me',
  // Everyday services.
  'yahoo.com', 'yimg.com', 'aol.com', 'duckduckgo.com', 'mozilla.org', 'samsung.com', 'roku.com', 'slack.com', 'weather.com', 'cnn.com', 'foxnews.com', 'nytimes.com', 'usatoday.com', 'espn.com',
  'cvs.com', 'walgreens.com', 'webmd.com', 'mayoclinic.org', 'goodrx.com', 'aarp.org', 'va.gov', 'usa.gov', 'cdc.gov', 'nih.gov',
  'homedepot.com', 'lowes.com', 'kroger.com', 'samsclub.com', 'etsy.com', 'uber.com', 'lyft.com', 'doordash.com', 'airbnb.com', 'booking.com', 'expedia.com',
  'navyfederal.org', 'usaa.com', 'pnc.com', 'truist.com', 'ally.com', 'fidelity.com', 'vanguard.com', 'schwab.com', 'intuit.com', 'creditkarma.com', 'experian.com', 'equifax.com', 'transunion.com'
];
// Hosting platforms: individual sites under them can be blocked, but never the platform itself.
const PLATFORMS = ['weebly.com', 'weeblysite.com', 'wixsite.com', 'wix.com', '000webhostapp.com', 'firebaseapp.com', 'web.app', 'pages.dev', 'workers.dev', 'netlify.app', 'github.io', 'blogspot.com', 'square.site', 'webflow.io', 'glitch.me', 'herokuapp.com', 'azurewebsites.net', 'myshopify.com', 'godaddysites.com', 'notion.site', 'canva.site', 'carrd.co', 'framer.website', 'ipfs.io',
  'appspot.com', 'run.app', 'cloudfunctions.net', 'firebaseio.com', 'page.link', 'app.link', 'onelink.me', 'azure.com', 'cloudapp.azure.com', 'azurefd.net', 'trafficmanager.net', 'elasticbeanstalk.com', 'r2.dev', 'b-cdn.net', 'replit.app', 'netlify.com', 'gitbook.io', 'readthedocs.io', 'squarespace.com', 'wordpress.com', 'tumblr.com', 'medium.com', 'substack.com', 'typeform.com', 'wufoo.com', 'formstack.com', 'hs-sites.com', 'hubspotlinks.com', 'sendgrid.net', 'zendesk.com', 'freshdesk.com', 'box.com', 'mediafire.com', 'secureserver.net'];

const neverBlock = new Set(NEVER_BLOCK);
const platforms = new Set(PLATFORMS);

export function normalizeHost(name) {
  const host = String(name || '').toLowerCase().replace(/\.$/, '');
  return /^[a-z0-9_-]+(\.[a-z0-9_-]+)+$/.test(host) && host.length <= 253 ? host : null;
}

// Returns each parent of a hostname, longest first: a.b.example.com -> [a.b.example.com, b.example.com, example.com].
function parents(host) {
  const parts = host.split('.');
  return parts.slice(0, -1).map((_, i) => parts.slice(i).join('.'));
}

export function isProtected(host) {
  const chain = parents(host);
  if (chain.some(name => neverBlock.has(name))) return true;
  // The platform itself, or its www, stays reachable.
  return platforms.has(host) || (host.startsWith('www.') && platforms.has(host.slice(4)));
}

// Does a set of allowed hostnames include this one, or a parent of it?
export function covers(hosts, name) {
  const host = normalizeHost(name);
  return !!host && parents(host).some(parent => hosts.has(parent));
}

// The name to save when a caregiver allows a blocked site: without "www." so the whole site
// opens. Proteva's test address can't be allowed, or it could no longer prove protection is on.
export function allowableHost(name) {
  const host = normalizeHost(name);
  if (!host || host === TEST_HOST) return null;
  return host.startsWith('www.') && host.slice(4).includes('.') ? host.slice(4) : host;
}

// list: a Set of lower-case hostnames. A listed name also blocks its subdomains.
export function createPolicy(list = new Set()) {
  return {
    size: list.size,
    decide(name) {
      const host = normalizeHost(name);
      if (!host) return null;
      if (host === TEST_HOST) return { host, reason: 'test' };
      if (isProtected(host)) return null;
      for (const candidate of parents(host)) {
        if (platforms.has(candidate) || neverBlock.has(candidate)) break;
        if (list.has(candidate)) return { host, reason: 'scam-list' };
      }
      return null;
    }
  };
}

// Reads a plain list: one hostname per line; blank lines and # comments are ignored.
export function parseList(text) {
  const list = new Set();
  for (const line of String(text || '').split(/\r?\n/)) {
    const host = normalizeHost(line.replace(/#.*/, '').trim());
    if (host && !isProtected(host)) list.add(host);
  }
  return list;
}
