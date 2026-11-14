# pki_trust - trust anchors and revocation sources for the benchmark (TEST ONLY)

`analyze_dir(samples/)` picks this directory up automatically and disables network access, so
benchmark results cannot drift with the Internet. `anchors/`: root CAs of the self-built test PKIs only
(a self-signed leaf such as sample b13 is deliberately absent - "not in the trust store" is its defect).
`crl/`: local CRLs. `url_map.json`: maps CDP/AIA URLs in the certificates to files here.
