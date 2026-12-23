// Advisory context only: dangerous Office capabilities are not CVE proof.
(function (root) {
  let catalog = new Map();
  const relevant = { legacy_equation: ["CVE-2017-11882", "CVE-2018-0802"] };
  function init(data) {
    catalog = new Map((data && data.advisories || []).map(a => [a.id, a]));
    return { advisory_count: catalog.size };
  }
  function forAttachments(items) {
    const found = new Map();
    for (const item of items || []) for (const cap of item.capabilities || []) {
      for (const id of relevant[cap.id] || []) {
        if (!catalog.has(id)) continue;
        const record = catalog.get(id);
        const key = id + ":" + item.filename;
        found.set(key, { id, title: record.title, filename: item.filename, capability: cap.id,
          status: "related_advisory", confirmed: false,
          explanation: "İlgili bileşen bulundu; bu dosyada belirli CVE sömürüsünü kanıtlamaz",
          reference: "https://www.cve.org/CVERecord?id=" + id, kev: true });
      }
    }
    return Array.from(found.values());
  }
  root.PGCveContext = { init, forAttachments };
})(globalThis);
