# FileGuard Sky 🛡️☁️

A beginner-level cybersecurity mini project: a **fraud file detection** website
with a sky theme. It checks a file's name, extension, and size for common
warning signs — and gives a "weather report" style verdict.

## Project structure

```
fileguard-sky/
├── index.html          Home page (live drag-and-drop scanner)
├── guide.html           Guide page (explains each check)
├── about.html           About page (project info + disclaimer)
├── css/
│   └── style.css        All styling + sky theme + animations
├── js/
│   └── main.js           Nav menu, scroll reveal, scan logic
└── backend/
    └── scanner.py        Same checks, runnable in Python from the terminal
```

## How to run the website

No build tools or installs needed — it's plain HTML/CSS/JS.

1. Open the `fileguard-sky` folder
2. Double-click `index.html` to open it in your browser
   (or right-click → Open With → your browser)

That's it. All three pages link to each other through the navigation bar.

## How to run the Python version

Requires Python 3 (no extra libraries needed).

```bash
cd backend
python scanner.py
```

It will ask you for a file path, then print the same kind of verdict
you'd see on the website. You can also pass the path directly:

```bash
python scanner.py "C:\Users\you\Downloads\invoice.pdf.exe"
```

## What it checks (and what it doesn't)

✅ Checks:
- Disguised "double extensions" (e.g. `photo.jpg.exe`)
- Risky extensions that can run code (`.exe`, `.bat`, `.vbs`, etc.)
- Medium-risk compressed/macro files (`.zip`, `.xlsm`, etc.)
- Unusually large file size
- Missing file extension

❌ Does NOT check:
- Actual file content or byte-level signatures
- Real malware definitions
- Anything a real antivirus engine would scan for

This is intentional — the project is meant to teach the *first layer* of
thinking behind fraud file detection, in a way that's simple to read,
explain, and present.

## Ideas to extend this project

- Add a hash-checking feature (compare file hashes to a known-malware list)
- Read real file headers/magic bytes instead of just the extension
- Add a history log of previously scanned files
- Connect the Python script to a simple Flask web server
