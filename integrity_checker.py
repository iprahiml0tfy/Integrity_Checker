#!/usr/bin/env python3
"""
Professional File Integrity Checker
====================================

A defensive security tool that establishes a cryptographic hash baseline
for a directory tree and later verifies that tree against the baseline
to detect modified, deleted, or newly added files.

LEGAL / ETHICAL DISCLAIMER
---------------------------
This tool is intended STRICTLY for defensive security purposes: file
integrity monitoring (FIM) of systems and directories you own or are
authorized to manage. It performs no offensive actions and does not
modify monitored files. The author assumes no liability for misuse.

Author: Senior Python Security Engineer (portfolio project)
"""

import argparse
import hashlib
import json
import sys
from datetime import datetime
from pathlib import Path

# colorama provides cross-platform (Windows/Linux/Mac) colored terminal text.
from colorama import Fore, Style, init

# autoreset=True means every print() automatically resets color afterward,
# so we never have to manually append Style.RESET_ALL.
init(autoreset=True)

# --------------------------------------------------------------------------
# CONSTANTS
# --------------------------------------------------------------------------

# Supported hashing algorithms. SHA256 is the default because it offers a
# strong balance of security and performance and has no known practical
# collision attacks (unlike MD5 and SHA1, which are kept here only for
# compatibility/legacy comparison purposes).
SUPPORTED_ALGORITHMS = {"md5", "sha1", "sha256"}
DEFAULT_ALGORITHM = "sha256"

# Read files in fixed-size chunks to avoid loading huge files entirely
# into memory. 64 KB is a good balance between syscall overhead and
# memory footprint.
CHUNK_SIZE = 65536

# Default baseline database filename.
DEFAULT_BASELINE_FILE = "baseline.json"


# --------------------------------------------------------------------------
# HASHING
# --------------------------------------------------------------------------

def compute_file_hash(file_path, algorithm=DEFAULT_ALGORITHM):
    """
    Compute the cryptographic hash of a single file's contents.

    The file is read in fixed-size chunks (streaming) rather than all at
    once, so this function scales to very large files without exhausting
    memory.

    Args:
        file_path (Path): path to the file to hash.
        algorithm (str): one of 'md5', 'sha1', 'sha256'.

    Returns:
        str | None: hex digest string, or None if the file could not be
                     read (permission error, broken symlink, etc.).
    """
    # hashlib.new() lets us select the algorithm dynamically by name.
    hasher = hashlib.new(algorithm)

    try:
        with open(file_path, "rb") as f:
            # Read and feed the hasher chunk by chunk until EOF.
            while chunk := f.read(CHUNK_SIZE):
                hasher.update(chunk)
        return hasher.hexdigest()

    except PermissionError:
        # We don't have read access to this file -- log and skip it
        # rather than crashing the whole scan.
        print(f"{Fore.YELLOW}[!] Permission denied: {file_path}{Style.RESET_ALL}")
        return None

    except (OSError, FileNotFoundError) as exc:
        # Covers broken symlinks, files deleted mid-scan, I/O errors, etc.
        print(f"{Fore.YELLOW}[!] Could not read {file_path}: {exc}{Style.RESET_ALL}")
        return None


# --------------------------------------------------------------------------
# DIRECTORY SCANNING
# --------------------------------------------------------------------------

def scan_directory(target_dir, algorithm=DEFAULT_ALGORITHM):
    """
    Recursively walk a directory tree and hash every regular file found.

    Uses pathlib's rglob('*') for recursive traversal instead of os.walk,
    which keeps the code declarative and cross-platform.

    Args:
        target_dir (Path): root directory to scan.
        algorithm (str): hashing algorithm to use.

    Returns:
        dict: mapping of relative file path (str) -> hex digest (str).
    """
    file_hashes = {}

    # rglob('*') recursively yields every file and directory under
    # target_dir. We filter to regular files only (is_file()), which
    # naturally skips directories and most special files.
    for entry in target_dir.rglob("*"):
        if entry.is_file():
            digest = compute_file_hash(entry, algorithm)
            if digest is not None:
                # Store paths relative to the scanned root so the baseline
                # remains portable if the project folder is moved/renamed.
                relative_path = str(entry.relative_to(target_dir))
                file_hashes[relative_path] = digest

    return file_hashes


# --------------------------------------------------------------------------
# BASELINE CREATION
# --------------------------------------------------------------------------

def create_baseline(target_dir, baseline_file, algorithm=DEFAULT_ALGORITHM):
    """
    Build a baseline hash database for target_dir and save it as JSON.

    The baseline stores metadata (algorithm, timestamp, root path) plus
    a per-file hash map, so verify_integrity() can later reconstruct the
    exact conditions the baseline was created under.

    Args:
        target_dir (Path): directory to baseline.
        baseline_file (Path): output JSON file path.
        algorithm (str): hashing algorithm to use.

    Returns:
        int: number of files included in the baseline.
    """
    print(f"{Fore.CYAN}[*] Creating baseline for: {target_dir}{Style.RESET_ALL}")
    print(f"{Fore.CYAN}[*] Algorithm: {algorithm.upper()}{Style.RESET_ALL}\n")

    file_hashes = scan_directory(target_dir, algorithm)

    # Wrap the hash map with metadata so verification can be self-describing
    # (e.g. knowing which algorithm to re-hash with).
    baseline_data = {
        "metadata": {
            "target_directory": str(target_dir.resolve()),
            "algorithm": algorithm,
            "created_at": datetime.now().isoformat(timespec="seconds"),
            "file_count": len(file_hashes),
        },
        "files": file_hashes,
    }

    try:
        with open(baseline_file, "w", encoding="utf-8") as f:
            json.dump(baseline_data, f, indent=4, sort_keys=True)
    except OSError as exc:
        print(f"{Fore.RED}[!] Failed to write baseline file: {exc}{Style.RESET_ALL}")
        sys.exit(1)

    print(f"{Fore.GREEN}[+] Baseline created with {len(file_hashes)} files.")
    print(f"{Fore.GREEN}[+] Saved to: {baseline_file}{Style.RESET_ALL}")
    return len(file_hashes)


# --------------------------------------------------------------------------
# INTEGRITY VERIFICATION
# --------------------------------------------------------------------------

def load_baseline(baseline_file):
    """
    Load and parse a previously saved baseline JSON file.

    Args:
        baseline_file (Path): path to the baseline JSON file.

    Returns:
        dict: parsed baseline data (metadata + files).
    """
    try:
        with open(baseline_file, "r", encoding="utf-8") as f:
            return json.load(f)
    except FileNotFoundError:
        print(f"{Fore.RED}[!] Baseline file not found: {baseline_file}")
        print(f"{Fore.RED}[!] Run --create first to generate one.{Style.RESET_ALL}")
        sys.exit(1)
    except json.JSONDecodeError as exc:
        print(f"{Fore.RED}[!] Baseline file is corrupted/invalid JSON: {exc}{Style.RESET_ALL}")
        sys.exit(1)


def verify_integrity(target_dir, baseline_file):
    """
    Compare the current state of target_dir against a saved baseline.

    Re-hashes every file currently present using the SAME algorithm the
    baseline was created with (so results are apples-to-apples), then
    diffs the two file sets to classify each file as:

        - unchanged : hash matches baseline
        - modified  : file exists in both, but hash differs
        - deleted   : present in baseline, missing from current scan
        - added     : present now, absent from baseline

    Args:
        target_dir (Path): directory to verify.
        baseline_file (Path): path to the baseline JSON file.

    Returns:
        dict: {'unchanged': [...], 'modified': [...],
               'deleted': [...], 'added': [...]}
    """
    baseline_data = load_baseline(baseline_file)
    algorithm = baseline_data["metadata"]["algorithm"]
    baseline_hashes = baseline_data["files"]

    print(f"{Fore.CYAN}[*] Verifying: {target_dir}{Style.RESET_ALL}")
    print(f"{Fore.CYAN}[*] Baseline algorithm: {algorithm.upper()}{Style.RESET_ALL}\n")

    current_hashes = scan_directory(target_dir, algorithm)

    # Use set operations on the path keys for efficient, readable diffing.
    baseline_paths = set(baseline_hashes.keys())
    current_paths = set(current_hashes.keys())

    unchanged, modified = [], []
    for path in baseline_paths & current_paths:
        if baseline_hashes[path] == current_hashes[path]:
            unchanged.append(path)
        else:
            modified.append(path)

    deleted = sorted(baseline_paths - current_paths)   # in baseline, gone now
    added = sorted(current_paths - baseline_paths)      # new, not in baseline

    return {
        "unchanged": sorted(unchanged),
        "modified": sorted(modified),
        "deleted": deleted,
        "added": added,
    }


# --------------------------------------------------------------------------
# REPORTING
# --------------------------------------------------------------------------

def display_results(results):
    """
    Print a color-coded summary of the integrity verification results.

    Args:
        results (dict): output of verify_integrity().
    """
    print(f"\n{Fore.CYAN}{Style.BRIGHT}===== INTEGRITY CHECK RESULTS ====={Style.RESET_ALL}")
    print(f"Unchanged files : {len(results['unchanged'])}")
    print(f"Modified files  : {len(results['modified'])}")
    print(f"Deleted files   : {len(results['deleted'])}")
    print(f"Added files     : {len(results['added'])}\n")

    if results["modified"]:
        print(f"{Fore.YELLOW}{Style.BRIGHT}MODIFIED FILES:{Style.RESET_ALL}")
        for path in results["modified"]:
            print(f"{Fore.YELLOW}  [~] {path}{Style.RESET_ALL}")

    if results["deleted"]:
        print(f"\n{Fore.RED}{Style.BRIGHT}DELETED FILES:{Style.RESET_ALL}")
        for path in results["deleted"]:
            print(f"{Fore.RED}  [-] {path}{Style.RESET_ALL}")

    if results["added"]:
        print(f"\n{Fore.GREEN}{Style.BRIGHT}NEWLY ADDED FILES:{Style.RESET_ALL}")
        for path in results["added"]:
            print(f"{Fore.GREEN}  [+] {path}{Style.RESET_ALL}")

    if not (results["modified"] or results["deleted"] or results["added"]):
        print(f"{Fore.GREEN}[i] No changes detected. All files match the baseline.{Style.RESET_ALL}")


def save_report(results, target_dir, baseline_file):
    """
    Export a detailed integrity verification report to a timestamped
    .txt file.

    Args:
        results (dict): output of verify_integrity().
        target_dir (Path): directory that was verified.
        baseline_file (Path): baseline file that was used.

    Returns:
        str | None: filename of the generated report, or None on failure.
    """
    timestamp = datetime.now().strftime("%Y%m%d_%H%M%S")
    filename = f"integrity_report_{timestamp}.txt"

    try:
        with open(filename, "w", encoding="utf-8") as report_file:
            report_file.write("=" * 55 + "\n")
            report_file.write("      FILE INTEGRITY VERIFICATION REPORT\n")
            report_file.write("=" * 55 + "\n\n")
            report_file.write(f"Target directory : {target_dir.resolve()}\n")
            report_file.write(f"Baseline file    : {baseline_file}\n")
            report_file.write(f"Report generated : {datetime.now().strftime('%Y-%m-%d %H:%M:%S')}\n\n")

            report_file.write(f"Unchanged files  : {len(results['unchanged'])}\n")
            report_file.write(f"Modified files   : {len(results['modified'])}\n")
            report_file.write(f"Deleted files    : {len(results['deleted'])}\n")
            report_file.write(f"Added files      : {len(results['added'])}\n\n")

            report_file.write("-" * 55 + "\n")
            report_file.write("MODIFIED FILES\n")
            report_file.write("-" * 55 + "\n")
            for path in results["modified"]:
                report_file.write(f"  [~] {path}\n")
            if not results["modified"]:
                report_file.write("  (none)\n")

            report_file.write("\n" + "-" * 55 + "\n")
            report_file.write("DELETED FILES\n")
            report_file.write("-" * 55 + "\n")
            for path in results["deleted"]:
                report_file.write(f"  [-] {path}\n")
            if not results["deleted"]:
                report_file.write("  (none)\n")

            report_file.write("\n" + "-" * 55 + "\n")
            report_file.write("NEWLY ADDED FILES\n")
            report_file.write("-" * 55 + "\n")
            for path in results["added"]:
                report_file.write(f"  [+] {path}\n")
            if not results["added"]:
                report_file.write("  (none)\n")

            report_file.write("\n" + "=" * 55 + "\n")
            report_file.write("Generated for defensive security / FIM purposes only.\n")

        return filename

    except OSError as exc:
        print(f"{Fore.RED}[!] Failed to write report file: {exc}{Style.RESET_ALL}")
        return None


# --------------------------------------------------------------------------
# CLI / MENU HELPERS
# --------------------------------------------------------------------------

def print_banner():
    """Print a clean ASCII banner for the CLI tool."""
    banner = f"""
{Fore.CYAN}{Style.BRIGHT}=====================================================
        FILE INTEGRITY CHECKER (FIM Tool)
     Defensive Security & Monitoring Only
====================================================={Style.RESET_ALL}
"""
    print(banner)


def validate_directory(path_str):
    """
    Validate that a user-supplied path exists and is a directory.

    Used both by argparse (type=validate_directory) and the interactive
    menu, so validation logic lives in exactly one place.

    Args:
        path_str (str): raw path string from the user.

    Returns:
        Path: validated, resolved Path object.

    Raises:
        argparse.ArgumentTypeError: if the path is invalid.
    """
    path = Path(path_str).expanduser()
    if not path.exists():
        raise argparse.ArgumentTypeError(f"Path does not exist: {path_str}")
    if not path.is_dir():
        raise argparse.ArgumentTypeError(f"Path is not a directory: {path_str}")
    return path.resolve()


def interactive_menu():
    """
    Display an interactive text menu when the script is run with no
    command-line arguments, allowing the user to choose between creating
    a baseline or verifying integrity.
    """
    print_banner()
    print(f"{Fore.CYAN}1. Create baseline{Style.RESET_ALL}")
    print(f"{Fore.CYAN}2. Verify integrity{Style.RESET_ALL}")
    choice = input(f"\n{Fore.CYAN}Select an option (1-2): {Style.RESET_ALL}").strip()

    if choice == "1":
        dir_input = input(f"{Fore.CYAN}Directory to baseline: {Style.RESET_ALL}").strip()
        algo_input = input(
            f"{Fore.CYAN}Algorithm [md5/sha1/sha256] (default sha256): {Style.RESET_ALL}"
        ).strip().lower() or DEFAULT_ALGORITHM
        baseline_input = input(
            f"{Fore.CYAN}Baseline output file (default {DEFAULT_BASELINE_FILE}): {Style.RESET_ALL}"
        ).strip() or DEFAULT_BASELINE_FILE

        try:
            target_dir = validate_directory(dir_input)
        except argparse.ArgumentTypeError as exc:
            print(f"{Fore.RED}[!] {exc}{Style.RESET_ALL}")
            sys.exit(1)

        if algo_input not in SUPPORTED_ALGORITHMS:
            print(f"{Fore.RED}[!] Unsupported algorithm: {algo_input}{Style.RESET_ALL}")
            sys.exit(1)

        create_baseline(target_dir, Path(baseline_input), algo_input)

    elif choice == "2":
        dir_input = input(f"{Fore.CYAN}Directory to verify: {Style.RESET_ALL}").strip()
        baseline_input = input(
            f"{Fore.CYAN}Baseline file to compare against (default {DEFAULT_BASELINE_FILE}): {Style.RESET_ALL}"
        ).strip() or DEFAULT_BASELINE_FILE

        try:
            target_dir = validate_directory(dir_input)
        except argparse.ArgumentTypeError as exc:
            print(f"{Fore.RED}[!] {exc}{Style.RESET_ALL}")
            sys.exit(1)

        baseline_file = Path(baseline_input)
        results = verify_integrity(target_dir, baseline_file)
        display_results(results)
        report_name = save_report(results, target_dir, baseline_file)
        if report_name:
            print(f"\n{Fore.CYAN}[+] Report saved to: {report_name}{Style.RESET_ALL}")

    else:
        print(f"{Fore.RED}[!] Invalid selection. Please choose 1 or 2.{Style.RESET_ALL}")
        sys.exit(1)


# --------------------------------------------------------------------------
# ARGUMENT PARSING
# --------------------------------------------------------------------------

def build_arg_parser():
    """
    Construct the argparse.ArgumentParser for non-interactive CLI use.

    Returns:
        argparse.ArgumentParser
    """
    parser = argparse.ArgumentParser(
        description="File Integrity Checker - defensive FIM tool for "
                    "creating and verifying directory hash baselines.",
        epilog="Examples:\n"
               "  %(prog)s --create --dir ./project --baseline baseline.json\n"
               "  %(prog)s --verify --dir ./project --baseline baseline.json\n"
               "  %(prog)s --create --dir ./project --algorithm sha1\n"
               "  %(prog)s                     (launches interactive menu)",
        formatter_class=argparse.RawDescriptionHelpFormatter,
    )

    # Mutually exclusive: the user picks either --create or --verify,
    # never both in the same invocation.
    mode_group = parser.add_mutually_exclusive_group()
    mode_group.add_argument(
        "--create", action="store_true",
        help="Create a new baseline hash database for the target directory."
    )
    mode_group.add_argument(
        "--verify", action="store_true",
        help="Verify the target directory against an existing baseline."
    )

    parser.add_argument(
        "--dir", type=str, metavar="PATH",
        help="Target directory to scan (required for --create/--verify)."
    )
    parser.add_argument(
        "--baseline", type=str, default=DEFAULT_BASELINE_FILE, metavar="FILE",
        help=f"Baseline JSON file path (default: {DEFAULT_BASELINE_FILE})."
    )
    parser.add_argument(
        "--algorithm", type=str, default=DEFAULT_ALGORITHM,
        choices=sorted(SUPPORTED_ALGORITHMS),
        help=f"Hashing algorithm to use (default: {DEFAULT_ALGORITHM})."
    )

    return parser


# --------------------------------------------------------------------------
# MAIN ENTRY POINT
# --------------------------------------------------------------------------

def main():
    """
    Main program flow. Supports two modes:
      1. CLI mode  - triggered by --create or --verify flags.
      2. Menu mode - triggered when the script is run with no arguments.
    """
    parser = build_arg_parser()
    args = parser.parse_args()

    # No mode flag given -> fall back to the interactive menu.
    if not args.create and not args.verify:
        interactive_menu()
        return

    print_banner()

    # Both --create and --verify require --dir; validate it up front.
    if not args.dir:
        print(f"{Fore.RED}[!] --dir is required when using --create or --verify.{Style.RESET_ALL}")
        sys.exit(1)

    try:
        target_dir = validate_directory(args.dir)
    except argparse.ArgumentTypeError as exc:
        print(f"{Fore.RED}[!] {exc}{Style.RESET_ALL}")
        sys.exit(1)

    baseline_file = Path(args.baseline)

    if args.create:
        create_baseline(target_dir, baseline_file, args.algorithm)

    elif args.verify:
        results = verify_integrity(target_dir, baseline_file)
        display_results(results)
        report_name = save_report(results, target_dir, baseline_file)
        if report_name:
            print(f"\n{Fore.CYAN}[+] Report saved to: {report_name}{Style.RESET_ALL}")


if __name__ == "__main__":
    # Wrap the whole program so unexpected errors never dump a raw
    # traceback -- we print something readable and exit cleanly instead.
    try:
        main()
    except KeyboardInterrupt:
        print(f"\n{Fore.RED}[!] Operation cancelled by user.{Style.RESET_ALL}")
        sys.exit(1)
    except Exception as unexpected_error:
        print(f"{Fore.RED}[!] Unexpected error: {unexpected_error}{Style.RESET_ALL}")
        sys.exit(1)
