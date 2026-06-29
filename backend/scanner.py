"""
FileGuard Sky - scanner.py
---------------------------
A BEGINNER-LEVEL Python script for a cybersecurity mini project.

What this script does:
  1. Takes a file path from the user (or command line)
  2. Looks at the file's name, extension, and size
  3. Prints a simple "sky-themed" verdict, just like the website does

What this script does NOT do:
  - It does not read the file's actual content/bytes
  - It does not check virus signatures or run any real antivirus engine
  - It is for LEARNING purposes only

How to run it:
    python scanner.py
    python scanner.py path/to/somefile.pdf
"""

import os
import sys

# Extensions that can directly run code on a computer -> high risk
HIGH_RISK_EXTENSIONS = ["exe", "bat", "cmd", "scr", "vbs", "js", "jar", "msi", "ps1"]

# Extensions that can hide or compress other files -> medium risk
MEDIUM_RISK_EXTENSIONS = ["zip", "rar", "7z", "docm", "xlsm"]

# Common "safe-looking" document extensions, used to detect double extensions
COMMON_DOC_EXTENSIONS = ["pdf", "doc", "docx", "jpg", "png", "txt", "xls", "xlsx"]

# Files larger than this (in MB) are flagged as unusually large
MAX_SAFE_SIZE_MB = 25


def get_extension_parts(filename):
    """Split a filename into all of its dot-separated parts.
    Example: 'invoice.pdf.exe' -> ['invoice', 'pdf', 'exe']
    """
    return filename.lower().split(".")


def format_size(num_bytes):
    """Turn a raw byte count into a friendly string like '2.35 MB'."""
    if num_bytes < 1024:
        return f"{num_bytes} B"
    elif num_bytes < 1024 * 1024:
        return f"{num_bytes / 1024:.1f} KB"
    else:
        return f"{num_bytes / (1024 * 1024):.2f} MB"


def analyze_file(filepath):
    """
    Look at one file and return a dictionary with:
      - risk_level: 'safe', 'warning', or 'danger'
      - reasons: a list of plain-English explanations
    """
    filename = os.path.basename(filepath)
    parts = get_extension_parts(filename)
    extension = parts[-1] if len(parts) > 1 else ""

    file_size_bytes = os.path.getsize(filepath)
    file_size_mb = file_size_bytes / (1024 * 1024)

    reasons = []
    risk_level = "safe"

    # Check 1: double extension trick (e.g. invoice.pdf.exe)
    if len(parts) > 2:
        second_last_ext = parts[-2]
        if second_last_ext in COMMON_DOC_EXTENSIONS and extension in HIGH_RISK_EXTENSIONS:
            reasons.append(
                f'Disguised file name: looks like a "{second_last_ext}" '
                f'but is really a "{extension}" file'
            )
            risk_level = "danger"

    # Check 2: high-risk extension
    if extension in HIGH_RISK_EXTENSIONS:
        reasons.append(f'File type ".{extension}" can run code on your computer')
        risk_level = "danger"

    # Check 3: medium-risk extension (only if not already marked dangerous)
    if risk_level != "danger" and extension in MEDIUM_RISK_EXTENSIONS:
        reasons.append(f'File type ".{extension}" can contain hidden or compressed content')
        risk_level = "warning"

    # Check 4: unusually large file
    if file_size_mb > MAX_SAFE_SIZE_MB:
        reasons.append(f"File is larger than {MAX_SAFE_SIZE_MB} MB - worth a closer look")
        if risk_level == "safe":
            risk_level = "warning"

    # Check 5: no extension at all
    if extension == "":
        reasons.append("File has no extension - unclear what type it really is")
        if risk_level == "safe":
            risk_level = "warning"

    if not reasons:
        reasons.append("No risky extension, disguised name, or unusual size detected")

    return {
        "filename": filename,
        "size": format_size(file_size_bytes),
        "risk_level": risk_level,
        "reasons": reasons,
    }


def print_verdict(result):
    """Print the analysis result with a sky-themed message, matching the website."""
    icons = {"safe": "🌤️", "warning": "⛅", "danger": "⛈️"}
    titles = {
        "safe": "CLEAR SKIES - file looks safe",
        "warning": "CAUTION - proceed carefully",
        "danger": "STORM WARNING - suspicious file",
    }

    risk = result["risk_level"]

    print("\n" + "=" * 50)
    print(f"  File:      {result['filename']}")
    print(f"  Size:      {result['size']}")
    print(f"  Verdict:   {icons[risk]}  {titles[risk]}")
    print("-" * 50)
    print("  Reasons:")
    for reason in result["reasons"]:
        print(f"   - {reason}")
    print("=" * 50 + "\n")


def main():
    # Get the file path either from a command-line argument or by asking the user
    if len(sys.argv) > 1:
        filepath = sys.argv[1]
    else:
        filepath = input("Enter the path of the file you want to scan: ").strip()

    if not os.path.isfile(filepath):
        print(f"\nError: '{filepath}' is not a valid file. Please check the path and try again.\n")
        return

    result = analyze_file(filepath)
    print_verdict(result)
    print("Reminder: this is a beginner-level demo. It does not replace real antivirus software.\n")


if __name__ == "__main__":
    main()
