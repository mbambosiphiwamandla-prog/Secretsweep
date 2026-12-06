"""Write synthetic sample files with FAKE secrets. Values are built at runtime so
no real-looking credential is stored in the repository."""
import os
import sys

out = sys.argv[1] if len(sys.argv) > 1 else "samples/generated"
os.makedirs(out, exist_ok=True)

aws = "AKIA" + "IOSFODNN7EXAMPLE"
gh = "ghp_" + "Ab1Cd2Ef3Gh4Ij5Kl6Mn7Op8Qr9St0Uv1Wx2"[:36]
files = {
    "config.py": f'AWS_KEY = "{aws}"  # fake\nDB_PASSWORD = "hunter2hunter2"\n',
    "deploy.sh": f"export TOKEN={gh}\ncurl https://admin:s3cr3tpass@db.example.com/dump\n",
    "clean.py": "print('nothing to see here')\n",
    "ignored.py": f'KEY = "{aws}"  # secretsweep:ignore\n',
}
for name, body in files.items():
    with open(os.path.join(out, name), "w") as fh:
        fh.write(body)
print(f"wrote {len(files)} sample files to {out}")
