# Advisory capture representation

The complete official scanner captures and original reports remain retained in
the private task evidence. Public streams preserve every config, SBOM, finding
and error object unchanged; unrelated advisory bodies and progress events are
omitted. Input metadata records both the complete capture hash and projected
stream/report hashes. All three GO-2026-6809 finding events remain in each lane,
and both reports remain failed. No scanner rule or finding is suppressed.

The PostgreSQL plan audit expresses runtime filenames and public SHA-256 values
as explicit path/checksum records. Reconstructing the original map and canonical
JSON reproduces the exact executed plan bytes and its original checksum; no
execution binding or visible checksum information is omitted. The postflight
receipt is retained byte-exact as a raw .stdout capture.
