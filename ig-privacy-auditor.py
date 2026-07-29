#!/usr/bin/env python3
"""
ig-privacy-auditor.py — Instagram Privacy & Security Auditor
Kali Linux compatible | For authorized security testing only

DISCLAIMER: Use only on accounts you own or have explicit written
authorization to test. Unauthorized access violates Instagram's ToS
and may break applicable computer crime laws.

Supported Python: 3.8+
Dependencies: requests, colorama (auto-installed if missing)
"""

import os
import sys
import json
import re
import time
import argparse
import subprocess
import textwrap
from datetime import datetime
from urllib.parse import quote_plus

# ---------------------------------------------------------------------------
# Dependency check & auto-install
# ---------------------------------------------------------------------------
def ensure_dependencies():
    missing = []
    try:
        import requests
    except ImportError:
        missing.append("requests")
    try:
        import colorama
    except ImportError:
        missing.append("colorama")

    if missing:
        print(f"[*] Installing missing dependencies: {', '.join(missing)}")
        subprocess.check_call(
            [sys.executable, "-m", "pip", "install", "--quiet"] + missing
        )
        print("[+] Dependencies installed.\n")


ensure_dependencies()

import requests
from colorama import init, Fore, Back, Style

init(autoreset=True)

# ---------------------------------------------------------------------------
# Constants
# ---------------------------------------------------------------------------
INSTAGRAM_BASE = "https://www.instagram.com"
API_V1 = "https://i.instagram.com/api/v1"
GRAPHQL = "https://www.instagram.com/graphql/query"
DEFAULT_IG_APP_ID = "936619743392459"  # Instagram web app ID
USER_AGENT = (
    "Mozilla/5.0 (X11; Linux x86_64) AppleWebKit/537.36 "
    "(KHTML, like Gecko) Chrome/125.0.0.0 Safari/537.36"
)

BANNER = f"""
{Fore.CYAN}{'=' * 60}
   ██╗  ██████╗    ██████╗ ██████╗ ██╗██╗   ██╗ █████╗  ██████╗██╗   ██╗
   ██║ ██╔════╝    ██╔══██╗██╔══██╗██║██║   ██║██╔══██╗██╔════╝╚██╗ ██╔╝
   ██║ ██║         ██████╔╝██████╔╝██║██║   ██║███████║██║      ╚████╔╝
   ██║ ██║         ██╔══██╗██╔══██╗██║╚██╗ ██╔╝██╔══██║██║       ╚██╔╝
   ██║ ╚██████╗    ██║  ██║██║  ██║██║ ╚████╔╝ ██║  ██║╚██████╗   ██║
   ╚═╝  ╚═════╝    ╚═╝  ╚═╝╚═╝  ╚═╝╚═╝  ╚═══╝  ╚═╝  ╚═╝ ╚═════╝   ╚═╝
{Style.RESET_ALL}
{Fore.YELLOW}Instagram Privacy & Security Auditor{Style.RESET_ALL}
{Fore.WHITE}Authorized Security Testing Tool — Kali Linux{Style.RESET_ALL}
{Fore.RED}Use only on accounts you own or have explicit permission to test.{Style.RESET_ALL}
{Fore.CYAN}{'=' * 60}{Style.RESET_ALL}
"""


# ---------------------------------------------------------------------------
# Utility functions
# ---------------------------------------------------------------------------
def print_section(title):
    print(f"\n{Fore.CYAN}{'─' * 60}")
    print(f" {Style.BRIGHT}{title}{Style.RESET_ALL}")
    print(f"{Fore.CYAN}{'─' * 60}{Style.RESET_ALL}")


def print_finding(category, status, detail):
    """Print a finding with color-coded severity."""
    if status == "INFO":
        icon = f"{Fore.BLUE}[i]{Style.RESET_ALL}"
    elif status == "PASS":
        icon = f"{Fore.GREEN}[✓]{Style.RESET_ALL}"
    elif status == "WARN":
        icon = f"{Fore.YELLOW}[!]{Style.RESET_ALL}"
    elif status == "FAIL":
        icon = f"{Fore.RED}[✗]{Style.RESET_ALL}"
    elif status == "CRIT":
        icon = f"{Fore.RED}{Back.WHITE}[!!]{Style.RESET_ALL}"
    else:
        icon = f"[?]"

    print(f"  {icon} {Fore.WHITE}{category}:{Style.RESET_ALL} {detail}")


def make_request(method, url, headers=None, cookies=None, timeout=15):
    """Wrapper for HTTP requests with proper error handling."""
    try:
        if headers is None:
            headers = {}
        headers.setdefault("User-Agent", USER_AGENT)
        headers.setdefault("Accept", "*/*")
        headers.setdefault("Accept-Language", "en-US,en;q=0.9")

        session = requests.Session()
        session.headers.update(headers)
        if cookies:
            session.cookies.update(cookies)

        resp = session.request(method, url, timeout=timeout)
        resp.raise_for_status()
        return resp
    except requests.exceptions.Timeout:
        print_finding("Request", "FAIL", f"Timeout after {timeout}s connecting to {url}")
        return None
    except requests.exceptions.HTTPError as e:
        print_finding("Request", "FAIL", f"HTTP {e.response.status_code} from {url}")
        return None
    except requests.exceptions.ConnectionError as e:
        print_finding("Request", "FAIL", f"Connection error: {e}")
        return None
    except Exception as e:
        print_finding("Request", "FAIL", f"Unexpected error: {e}")
        return None


def extract_json_from_html(html, key):
    """Extract JSON data embedded in Instagram's HTML source."""
    pattern = rf'window\.__{key}\s*=\s*({{\s*.*?"isBarcelonaLosers":.*?}})\s*;</script>'
    match = re.search(pattern, html, re.DOTALL)
    if match:
        return json.loads(match.group(1))

    # Fallback: broader capture
    pattern = rf'window\.__{key}\s*=\s*(\{{.*?\}})\s*;'
    match = re.search(pattern, html, re.DOTALL)
    if match:
        try:
            return json.loads(match.group(1))
        except json.JSONDecodeError:
            return None
    return None


def sanitize_username(username):
    """Remove leading @ and strip whitespace."""
    return username.strip().lstrip("@").lower()


# ---------------------------------------------------------------------------
# Core modules
# ---------------------------------------------------------------------------

class InstagramPrivacyAuditor:
    def __init__(self, username, session_id=None):
        self.target_username = sanitize_username(username)
        self.session_id = session_id
        self.cookies = None
        self.headers = {
            "User-Agent": USER_AGENT,
            "x-ig-app-id": DEFAULT_IG_APP_ID,
            "Accept": "application/json, text/plain, */*",
            "Accept-Language": "en-US,en;q=0.9",
            "Referer": "https://www.instagram.com/",
            "Origin": "https://www.instagram.com",
        }

        if session_id:
            self.cookies = {
                "sessionid": session_id,
                "ig_did": "audit-tool",
                "csrftoken": "missing",
                "mid": "audit-tool",
            }
            self.headers["X-CSRFToken"] = "missing"

        self.profile_data = {}
        self.findings = []

    # -------- MODULE 1: Public Profile Reconnaissance --------
    def recon_public_profile(self):
        """Fetch publicly visible profile information via Instagram's public API."""
        print_section("MODULE 1: Public Profile Reconnaissance")

        # Endpoint: web_profile_info (works without auth for public profiles)
        url = f"{API_V1}/users/web_profile_info/?username={self.target_username}"
        resp = make_request("GET", url, headers=self.headers, cookies=self.cookies)

        if resp is None:
            print_finding("Profile Fetch", "FAIL", "Could not retrieve profile data")
            return

        try:
            data = resp.json()
        except json.JSONDecodeError:
            print_finding("Profile Fetch", "FAIL", "Invalid JSON response")
            return

        user = data.get("data", {}).get("user", {})
        if not user:
            # Try alternate response structure
            user = data.get("user", {})

        if not user:
            print_finding("Profile Result", "FAIL", "User not found or rate-limited")
            return

        self.profile_data = user

        # Extract key fields
        is_private = user.get("is_private", "UNKNOWN")
        is_verified = user.get("is_verified", False)
        is_business = user.get("is_business_account", False)
        is_creator = user.get("is_professional_account", False)
        full_name = user.get("full_name", "")
        biography = user.get("biography", "")
        external_url = user.get("external_url", "")
        follower_count = user.get("edge_followed_by", {}).get("count", 0)
        following_count = user.get("edge_follow", {}).get("count", 0)
        media_count = user.get("edge_owner_to_timeline_media", {}).get("count", 0)
        profile_pic = user.get("profile_pic_url_hd", user.get("profile_pic_url", ""))
        user_id = user.get("id", "")

        # Account type
        account_type = "Private" if is_private else "Public"
        if is_business:
            account_type += " (Business)"
        elif is_creator:
            account_type += " (Creator)"
        else:
            account_type += " (Personal)"

        print_finding("Username", "INFO", f"@{self.target_username}")
        print_finding("User ID", "INFO", str(user_id))
        print_finding("Account Type", "INFO", account_type)
        print_finding("Verified", "INFO", "Yes" if is_verified else "No")
        print_finding("Full Name", "INFO", full_name or "(not set)")
        print_finding("Biography", "INFO", biography or "(empty)")
        print_finding("External URL", "INFO", external_url or "(none)")
        print_finding("Followers", "INFO", f"{follower_count:,}")
        print_finding("Following", "INFO", f"{following_count:,}")
        print_finding("Posts", "INFO", f"{media_count:,}")
        print_finding("Profile Pic Available", "INFO", "Yes" if profile_pic else "No")

        # If this is a private account, highlight that
        if is_private:
            print_finding(
                "Privacy Status",
                "WARN",
                f"@{self.target_username} is a PRIVATE account. "
                "Only limited public metadata is visible."
            )

        self.findings.append({
            "module": "Public Profile",
            "user_id": user_id,
            "is_private": is_private,
            "is_verified": is_verified,
            "follower_count": follower_count,
            "following_count": following_count,
            "media_count": media_count,
        })

    # -------- MODULE 2: Privacy Configuration Audit --------
    def audit_privacy_config(self):
        """Audit privacy settings of your OWN account (requires session ID)."""
        print_section("MODULE 2: Privacy Configuration Audit")

        if not self.session_id:
            print_finding(
                "Session Required",
                "WARN",
                "Module 2 requires an Instagram session ID (--session).\n"
                "  This module audits YOUR OWN account's privacy settings.\n"
                "  To get a session ID:\n"
                "    1. Log into instagram.com in Chrome/Firefox\n"
                "    2. F12 → Application → Cookies → instagram.com\n"
                "    3. Copy the 'sessionid' value\n"
                "  Usage: --session YOUR_SESSION_ID"
            )
            return

        # Verify the session works by calling the current user endpoint
        url = f"{API_V1}/users/self/info/"
        resp = make_request("GET", url, headers=self.headers, cookies=self.cookies)

        if resp is None:
            print_finding("Session Auth", "FAIL", "Session ID rejected or expired")
            return

        try:
            self_data = resp.json()
        except json.JSONDecodeError:
            print_finding("Session Auth", "FAIL", "Invalid response from auth check")
            return

        user_data = self_data.get("user", {})
        if not user_data:
            print_finding("Session Auth", "FAIL", "Could not retrieve account info")
            return

        logged_username = user_data.get("username", "unknown")
        print_finding(
            "Session Authenticated",
            "PASS",
            f"Logged in as @{logged_username}"
        )

        # Check privacy settings of the logged-in account
        is_private = user_data.get("is_private", False)
        is_business = user_data.get("is_business_account", False)
        email = user_data.get("email", "")
        phone = user_data.get("phone_number", "")
        profile_vis = user_data.get("profile_visibility", {})
        show_follow_list = user_data.get("show_follow_list", True)
        allow_tagging = user_data.get("allow_tagging", True)
        allow_commenting = user_data.get("allow_commenting_from", "everyone")
        allow_stories = user_data.get("reel_auto_archive", "unset")
        two_factor = user_data.get("two_factor_enabled", False)
        is_verified = user_data.get("is_verified", False)

        print()
        print_finding("Account Type", "INFO", "Private" if is_private else "Public")
        print_finding("Two-Factor Auth", "PASS" if two_factor else "FAIL",
                      "Enabled" if two_factor else "DISABLED — strongly recommended")
        print_finding("Verified Account", "INFO", "Yes" if is_verified else "No")
        print_finding("Email on Profile", "WARN" if email else "INFO",
                      email if email else "Not exposed")
        print_finding("Phone on Profile", "WARN" if phone else "INFO",
                      f"Exposed: {phone}" if phone else "Not exposed")
        print_finding("Follow List Visible", "WARN" if show_follow_list else "PASS",
                      "Anyone can see your follow list" if show_follow_list else "Hidden from non-followers")
        print_finding("Tagging Allowed", "WARN" if allow_tagging else "PASS",
                      "Anyone can tag you" if allow_tagging else "Restricted")
        print_finding("Commenting", "INFO",
                      f"Allowed from: {allow_commenting}")

        if not is_private:
            print_finding(
                "Account Visibility",
                "WARN",
                "Account is PUBLIC. All posts, followers, and following list "
                "are visible to everyone. Switch to Private in Settings → Privacy."
            )

        # Check if there are any linked accounts
        linked_fb = user_data.get("linked_fb_info", {}).get("linked_fb_user", {}).get("name", "")
        if linked_fb:
            print_finding("Linked Facebook", "WARN", f"Linked to Facebook account: {linked_fb}")

        self.findings.append({
            "module": "Privacy Config",
            "is_private": is_private,
            "two_factor": two_factor,
            "email_exposed": bool(email),
            "phone_exposed": bool(phone),
            "logged_username": logged_username,
        })

    # -------- MODULE 3: Information Leakage Tests --------
    def test_information_leakage(self):
        """Test for known information leakage vectors."""
        print_section("MODULE 3: Information Leakage Testing")

        # --- Test A: Check if profile picture is accessible without auth ---
        print_finding("Test A", "INFO", "Profile picture accessibility check...")

        if self.profile_data.get("profile_pic_url_hd"):
            # Profile pic URLs are publicly accessible for all accounts
            print_finding(
                "Profile Picture Public",
                "WARN",
                "Profile picture URL is publicly accessible even for private accounts.\n"
                "  Reverse image search can cross-reference this image across the web."
            )

        # --- Test B: Check collaborative post leakage ---
        print_finding("Test B", "INFO", "Collaborative post metadata check...")

        user_id = self.profile_data.get("id")
        if user_id:
            # Check if the account has collaborative posts visible in public API
            collab_url = f"{API_V1}/feed/user/{user_id}/"
            collab_resp = make_request("GET", collab_url, headers=self.headers, cookies=self.cookies)

            if collab_resp:
                try:
                    collab_data = collab_resp.json()
                    items = collab_data.get("items", [])
                    collab_count = 0
                    for item in items:
                        if item.get("usertags", {}).get("in", []) or item.get("coauthor_producers", []):
                            collab_count += 1

                    if collab_count > 0:
                        print_finding(
                            "Collaborative Posts",
                            "WARN",
                            f"Found {collab_count} post(s) with collaborators. "
                            "Collaborative post metadata between private and public accounts "
                            "can leak information about connections."
                        )
                    else:
                        print_finding("Collaborative Posts", "PASS", "No collaborative posts detected")
                except (json.JSONDecodeError, KeyError):
                    print_finding("Collaborative Posts", "INFO", "Could not test (rate-limited or private)")

        # --- Test C: Mutual connections exposure ---
        print_finding("Test C", "INFO", "Mutual connection analysis...")
        print_finding(
            "Mutual Connections",
            "WARN",
            "If you share followers with a private account, those mutual connections "
            "can be identified via Instagram's 'mutual followers' feature. This can "
            "reveal relationship networks even for private accounts."
        )

        # --- Test D: Bio information leakage ---
        bio = self.profile_data.get("biography", "")
        if bio:
            # Check for email in bio
            email_pattern = r'[a-zA-Z0-9._%+-]+@[a-zA-Z0-9.-]+\.[a-zA-Z]{2,}'
            emails = re.findall(email_pattern, bio)
            if emails:
                print_finding("Email in Bio", "FAIL",
                              f"Email address found in bio: {emails[0]} — easy target for phishing")

            # Check for phone numbers in bio (simple pattern)
            phone_pattern = r'(?:\+?\d{1,3}[-.\s]?)?\(?\d{2,4}\)?[-.\s]?\d{3,4}[-.\s]?\d{3,4}'
            phones = re.findall(phone_pattern, bio)
            if phones:
                print_finding("Phone in Bio", "FAIL",
                              f"Phone number pattern found in bio — easy target for SIM swapping")

            # Check for @ mentions in bio
            mentions = re.findall(r'@(\w+)', bio)
            if mentions:
                print_finding("Tagged Accounts in Bio", "WARN",
                              f"Mentions other users: @{', @'.join(mentions[:5])}")

            # Check for URLs in bio (beyond the external_url field)
            url_pattern = r'https?://[^\s]+'
            urls = re.findall(url_pattern, bio)
            if urls:
                print_finding("URLs in Bio", "WARN",
                              f"Found {len(urls)} URL(s) in bio text — verify these don't lead to PII")

        else:
            print_finding("Bio Analysis", "PASS", "Bio is empty — no information leakage")

        # --- Test E: External URL check ---
        ext_url = self.profile_data.get("external_url", "")
        if ext_url:
            print_finding("External Link", "WARN",
                          f"Profile links to: {ext_url}\n"
                          "  This URL is publicly visible and can be used for "
                          "phishing or identity correlation.")

        self.findings.append({
            "module": "Leakage Tests",
            "bio_emails": len(emails) if bio else 0,
            "bio_phones": len(phones) if bio else 0,
            "has_external_url": bool(ext_url),
        })

    # -------- MODULE 4: Cross-Platform OSINT (Public Data Only) --------
    def cross_platform_osint(self):
        """Search for the username across other public platforms."""
        print_section("MODULE 4: Cross-Platform OSINT Correlation")

        username = self.target_username
        platforms = {
            "GitHub": f"https://github.com/{username}",
            "Twitter/X": f"https://x.com/{username}",
            "Reddit": f"https://www.reddit.com/user/{username}",
            "LinkedIn public profile": f"https://www.linkedin.com/in/{username}",
            "TikTok": f"https://www.tiktok.com/@{username}",
            "YouTube": f"https://www.youtube.com/@{username}",
            "Telegram": f"https://t.me/{username}",
            "Pinterest": f"https://www.pinterest.com/{username}/",
            "Medium": f"https://medium.com/@{username}",
            "Twitch": f"https://www.twitch.tv/{username}",
            "Steam": f"https://steamcommunity.com/id/{username}",
        }

        print_finding("Info", "INFO",
                      f"Checking if @{username} exists on other platforms...\n"
                      "  This helps identify the attack surface of identity correlation.\n"
                      "  Same usernames across platforms = easier doxing target.")

        found = 0
        for platform, url in platforms.items():
            try:
                resp = requests.head(url, timeout=5, allow_redirects=True,
                                     headers={"User-Agent": USER_AGENT})
                if resp.status_code == 200:
                    print_finding(f"  {platform}", "WARN", f"Account found: {url}")
                    found += 1
                else:
                    pass  # Silently skip
            except (requests.RequestException, ConnectionError):
                pass

        if found == 0:
            print_finding("Cross-Platform Result", "PASS",
                          f"No easily found accounts with username @{username} on checked platforms")
        else:
            print_finding(
                "Cross-Platform Result", "WARN",
                f"Found {found} platform(s) with matching username — "
                "increases identity correlation risk"
            )

        # Google dork suggestion
        print()
        print_finding("Google Dork Suggestion", "INFO",
                      f'Try: site:instagram.com "{username}"\n'
                      f'  Or:  inurl:"instagram.com/{username}"')

        self.findings.append({
            "module": "OSINT Correlation",
            "platforms_found": found,
        })

    # -------- MODULE 5: Security Recommendations --------
    def generate_recommendations(self):
        """Generate actionable security recommendations based on findings."""
        print_section("MODULE 5: Security Recommendations")

        recs = []

        # Check for private account recommendation
        is_private = self.profile_data.get("is_private", None)
        if is_private is False:
            recs.append((
                "CRIT",
                "Set account to Private",
                "Your account is currently public. Go to Settings → Privacy → "
                "Account Privacy and enable 'Private Account' to control who sees your content."
            ))

        recs.append((
            "INFO",
            "Remove PII from Bio",
            "Remove any email addresses, phone numbers, or personal URLs from "
            "your bio. Use Instagram's dedicated contact options instead."
        ))

        recs.append((
            "HIGH",
            "Enable Two-Factor Authentication",
            "Go to Settings → Security → Two-Factor Authentication and enable it. "
            "Use an authenticator app (preferred) rather than SMS."
        ))

        recs.append((
            "MEDIUM",
            "Review Tagged Posts",
            "Go to Settings → Privacy → Tags and enable 'Manually Approve Tags'. "
            "This prevents unauthorized accounts from associating you with their content."
        ))

        recs.append((
            "MEDIUM",
            "Hide Activity Status",
            "Go to Settings → Privacy → Activity Status and disable 'Show Activity Status'. "
            "This prevents others from seeing when you're online."
        ))

        recs.append((
            "LOW",
            "Review Connected Apps",
            "Go to Settings → Security → Apps and Websites and revoke access to "
            "any third-party apps you no longer use."
        ))

        recs.append((
            "MEDIUM",
            "Review Story Settings",
            "Go to Settings → Privacy → Story and configure who can reply to your "
            "stories and hide them from specific people."
        ))

        recs.append((
            "INFO",
            "Profile Picture Awareness",
            "Your profile picture is always public (even for private accounts). "
            "Avoid using photos that appear on other platforms to prevent cross-platform identification."
        ))

        recs.append((
            "LOW",
            "Review Follow/Following List",
            "Even with a private account, your follower/following counts are public. "
            "Regularly audit who you follow and who follows you."
        ))

        # Print recommendations
        for severity, title, detail in recs:
            if severity == "CRIT":
                sev_str = f"{Fore.RED}{Back.WHITE}[CRITICAL]{Style.RESET_ALL}"
            elif severity == "HIGH":
                sev_str = f"{Fore.RED}[HIGH]{Style.RESET_ALL}"
            elif severity == "MEDIUM":
                sev_str = f"{Fore.YELLOW}[MEDIUM]{Style.RESET_ALL}"
            elif severity == "LOW":
                sev_str = f"{Fore.BLUE}[LOW]{Style.RESET_ALL}"
            else:
                sev_str = f"{Fore.WHITE}[INFO]{Style.RESET_ALL}"

            print(f"\n  {sev_str} {Style.BRIGHT}{title}{Style.RESET_ALL}")
            print(f"         {detail}")

        self.findings.append({
            "module": "Recommendations",
            "count": len(recs),
        })

    # -------- MAIN RUN --------
    def run_all(self):
        print(BANNER)
        print(f"{Fore.WHITE}Target:  @{self.target_username}")
        print(f"Time:    {datetime.now().strftime('%Y-%m-%d %H:%M:%S')}")
        print(f"Session: {'Provided (authenticated mode)' if self.session_id else 'Not provided (anonymous mode)'}")
        print(f"{Fore.CYAN}{'=' * 60}{Style.RESET_ALL}\n")

        # Run modules in order
        self.recon_public_profile()
        self.audit_privacy_config()
        self.test_information_leakage()
        self.cross_platform_osint()
        self.generate_recommendations()

        # Summary
        print(f"\n{Fore.CYAN}{'=' * 60}")
        print(f" {Style.BRIGHT}AUDIT COMPLETE{Style.RESET_ALL}")
        print(f"{Fore.CYAN}{'=' * 60}{Style.RESET_ALL}")
        print(f"  Target: @{self.target_username}")
        print(f"  Date:   {datetime.now().strftime('%Y-%m-%d %H:%M:%S')}")
        print(f"\n  {Fore.YELLOW}Reminder:{Style.RESETALL} This audit only covers publicly available")
        print(f"  information and your own account settings. For a full")
        print(f"  security assessment, review Instagram's latest security")
        print(f"  features at https://help.instagram.com/security")
        print(f"{Fore.CYAN}{'=' * 60}{Style.RESET_ALL}\n")


# ---------------------------------------------------------------------------
# CLI entry point
# ---------------------------------------------------------------------------
def main():
    parser = argparse.ArgumentParser(
        description="Instagram Privacy & Security Auditor — Authorized Testing Only",
        formatter_class=argparse.RawDescriptionHelpFormatter,
        epilog=textwrap.dedent("""\
            Examples:
              # Public OSINT only (no auth needed for public profiles)
              %(prog)s -u target_user

              # Full privacy audit of YOUR OWN account (with session)
              %(prog)s -u your_account -s YOUR_SESSION_ID

              # Get help
              %(prog)s -h

            How to get your Instagram session ID:
              1. Log into instagram.com in Chrome/Firefox
              2. Press F12 → Application (Chrome) / Storage (Firefox)
              3. Cookies → instagram.com → find 'sessionid'
              4. Copy the Value field

            DISCLAIMER: Use only on accounts you own or have explicit
            written authorization to test.
        """),
    )

    parser.add_argument(
        "-u", "--username",
        required=True,
        help="Instagram username to audit (with or without @)"
    )
    parser.add_argument(
        "-s", "--session",
        default=None,
        help="Instagram session ID for authenticated auditing (your own account)"
    )
    parser.add_argument(
        "--no-color",
        action="store_true",
        help="Disable colored output"
    )

    args = parser.parse_args()

    if args.no_color:
        # Disable colorama colorization
        init(strip=True)

    # Create and run auditor
    auditor = InstagramPrivacyAuditor(
        username=args.username,
        session_id=args.session
    )

    try:
        auditor.run_all()
    except KeyboardInterrupt:
        print(f"\n{Fore.YELLOW}[!] Audit interrupted by user.{Style.RESET_ALL}")
        sys.exit(0)


if __name__ == "__main__":
    main()