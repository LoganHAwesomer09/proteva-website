// Downloads Phishing.Database's active phishing domains (MIT License). The list is split
// into numbered parts named in a manifest file, so the manifest is read first.
export const SCAM_LIST_BASE = 'https://raw.githubusercontent.com/Phishing-Database/Phishing.Database/master/phishing-domains-ACTIVE/';
export const SCAM_LIST_SOURCE = 'Phishing.Database (MIT License), https://github.com/Phishing-Database/Phishing.Database';
const PART = /^phishing-domains-ACTIVE\d{1,3}\.txt$/;

// Returns the combined list text, or throws if any part can't be downloaded, so a
// half-downloaded list is never mistaken for the whole thing.
export async function downloadScamList(fetchImpl = fetch, timeoutMs = 60000) {
  const get = async name => {
    const response = await fetchImpl(SCAM_LIST_BASE + name, { signal: AbortSignal.timeout(timeoutMs) });
    if (!response.ok) throw new Error(name + ': HTTP ' + response.status);
    return response.text();
  };
  const parts = [...new Set((await get('phishing-domains-ACTIVE.manifest.txt')).split(/\s+/).filter(name => PART.test(name)))];
  if (!parts.length || parts.length > 50) throw new Error('Unexpected scam-list manifest');
  return (await Promise.all(parts.map(get))).join('\n');
}
