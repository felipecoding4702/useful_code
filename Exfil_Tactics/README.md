# Exfil Tactics — channel playbooks

Each folder = one tested channel. Every README is: setup -> push from target -> verify -> cleanup.

| Channel      | Status                          | Folder        |
|--------------|---------------------------------|---------------|
| Azure Blob   | VERIFIED (cpfsexfil.txt, 1895B) | azure-blob/   |
| AWS S3       | tooling ready (aws v2 installed)| aws-s3/       |
| ICMP         | VERIFIED loopback (257 chunks)  | icmp/         |
| Anaconda     | VPS-rehearsed, awaiting token   | anaconda/     |

Standing rules (apply to all):
- Landing infra lives ONLY in our own subscription/account. Never client-side.
- On target boxes: no cloud-CLI logins. Pass short-lived SAS / presigned / key env only.
- Rehearse the exact command from the VPS first, then run it on the target.
- Delete infra at engagement end (RG delete / bucket rm); revoke = rotate keys.
