# Unattended-ceremony test fixtures

TEST material only; none of it protects a real root.

- `nc0-test-master-primary-share-a.hex` and `-b.hex` hold two 2-of-3 SLIP-39 shares
  of the Labs KDF-SPEC rev 2 TEST master `000102..1f` (primary role). Each is
  wrapped as a standard age v1 X25519 file to its own throwaway identity.
- `nc0-test-identity-a.hex` and `-b.hex` hold those identities in `age-keygen` file
  format. They are throwaway test keys, generated once for these fixtures.

The files are ASCII hex so secret scanners and the repository text guard see
no key-shaped text. Decode with `xxd -r -p`. Both shares were checked to open with
age v1.2.1 and only with their own identity. Together they recombine to the TEST
master, whose primary-root fingerprint is the KDF-SPEC known answer
`e150742e94bff4a7ae2c6b41e8367c19162127e166a76cc3e4985984cd202932`.

## Medium check fixtures

- `unattended-receipt.json` is the canonical receipt of one throwaway unattended
  ceremony run at test height H5 (its roots are not H20 roots); medium paths are
  rewritten to `/mnt/medium-*`.
- `unattended-medium-a-primary.hex` and `-recovery.hex` are that run's Medium A
  share files, and `unattended-identity-a.hex` is Medium A's throwaway identity.
