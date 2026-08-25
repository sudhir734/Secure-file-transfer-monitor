"""
Helper utility to push SFTM repository to GitHub or another remote Git server using pure-Python Dulwich.
"""

import sys
import os
import dulwich.porcelain as git
from dulwich.repo import Repo


def push_repo(remote_url: str, refspec: str = "refs/heads/main", username: str = None, password: str = None):
    """Push the local SFTM repository to the designated remote repository URL."""
    repo = Repo(".")
    print(f"[*] Preparing to push local repository to: {remote_url}")

    # Set master or main branch ref
    head_ref = repo.head()
    print(f"[*] Current HEAD: {head_ref.decode('utf-8')}")

    try:
        git.push(repo, remote_url, refspec, username=username, password=password)
        print("[+] Successfully pushed repository to remote!")
    except Exception as e:
        print(f"[-] Push failed: {e}")
        print("\nNote: For GitHub authentication, pass a Personal Access Token (PAT) as the password.")


if __name__ == "__main__":
    if len(sys.argv) < 2:
        print("Usage: python push_to_remote.py <REMOTE_GIT_URL> [USERNAME] [TOKEN_OR_PASSWORD]")
        print("Example:")
        print("  python push_to_remote.py https://github.com/your-username/Secure-file-transfer-monitor.git your-username ghp_yourPersonalAccessToken")
        sys.exit(1)

    url = sys.argv[1]
    user = sys.argv[2] if len(sys.argv) > 2 else None
    token = sys.argv[3] if len(sys.argv) > 3 else None

    push_repo(url, username=user, password=token)
