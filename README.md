# Password_Checker
# Password Strength Analyzer + Breach Checker

A command-line tool that checks how strong a password is, and whether it has
ever appeared in a known data breach — without ever exposing the real
password over the internet.

## What it does

- Scores a password's strength based on length, character variety, and
  whether it's a commonly used password.
- Checks the password against the **Have I Been Pwned** breach database using
  a privacy-safe method called **k-Anonymity** (explained below).
- Prints a clear, color-free report you can screenshot for your portfolio.

## Why it's safe to use

This tool never sends your real password, or even a full hash of it, over
the internet. It only sends the first 5 characters of a SHA-1 hash to the
breach-check service — not enough information for anyone to reverse-engineer
your actual password. See the "How the Breach Check Works" section below for
the full explanation.

## Tools used (all free, all open-source)

| Tool | Purpose | Cost |
|---|---|---|
| Python 3 | Programming language | Free |
| `requests` library | Talks to the breach-check API | Free, open-source |
| Have I Been Pwned "Pwned Passwords" API | Public breach database | Free, no API key needed |

---

## PART 1 — Installing everything you need (one-time setup)

### Step 1: Install Python
1. Go to **https://www.python.org/downloads/**
2. Click the big "Download Python" button (it auto-detects your OS).
3. Run the installer.
   - **On Windows:** On the very first install screen, **check the box that
     says "Add Python to PATH"** before clicking Install. This step is easy
     to miss and causes most beginner issues.
   - **On Mac:** Just run the installer normally.
4. To confirm it worked, open a terminal:
   - **Windows:** Press the Windows key, type `cmd`, press Enter.
   - **Mac:** Press Cmd+Space, type `terminal`, press Enter.
5. Type this and press Enter:
   ```
   python --version
   ```
   (On Mac, if that doesn't work, try `python3 --version` instead.)
   You should see something like `Python 3.12.3`. If you see an error, redo
   Step 3 and make sure "Add to PATH" was checked.

### Step 2: Install Git (needed to upload to GitHub)
1. Go to **https://git-scm.com/downloads**
2. Download and install for your OS (default options are fine, just keep
   clicking "Next").
3. Confirm it worked — in the same terminal, type:
   ```
   git --version
   ```

### Step 3: Create a GitHub account (skip if you already have one)
1. Go to **https://github.com** and sign up — it's free.

### Step 4: Create a code editor (recommended, optional)
1. Install **VS Code** (free): **https://code.visualstudio.com/**
2. This just makes it easier to view/edit the code files. You technically
   don't need it, but it's recommended.

---

## PART 2 — Setting up the project folder on your computer

### Step 1: Create the project folder
1. Open your terminal (Command Prompt / Terminal app).
2. Navigate to wherever you want the project to live, for example your
   Desktop:
   ```
   cd Desktop
   ```
3. Create and enter a new folder:
   ```
   mkdir password-strength-checker
   cd password-strength-checker
   ```

### Step 2: Add the project files
Inside this folder, create the following files (use VS Code: File → New
File, then File → Save As, and name it exactly as shown). Copy the contents
I've provided for each one **exactly** into the matching file:

```
password-strength-checker/
├── password_checker.py     <- the main program (paste the code I gave you)
├── requirements.txt        <- lists the one library we need
├── README.md                <- this file
├── LICENSE                  <- open-source license
└── .gitignore                <- tells Git which files to ignore
```

**Where exactly to paste the code:**
- Open VS Code.
- File → Open Folder → select your `password-strength-checker` folder.
- Right-click the folder in the left sidebar → New File → name it
  `password_checker.py`.
- Paste the full Python code I provided into that file and save it
  (Ctrl+S / Cmd+S).
- Repeat for `requirements.txt`, `README.md`, `LICENSE`, and `.gitignore`
  with their respective contents.

### Step 3: Create a virtual environment (keeps things clean and isolated)
A virtual environment is just an isolated little Python setup so this
project's libraries don't interfere with anything else on your computer.

In your terminal, inside the `password-strength-checker` folder:

**Windows:**
```
python -m venv venv
venv\Scripts\activate
```

**Mac/Linux:**
```
python3 -m venv venv
source venv/bin/activate
```

You'll know it worked because you'll see `(venv)` appear at the start of
your terminal line.

### Step 4: Install the required library
With your virtual environment still active, run:
```
pip install -r requirements.txt
```
This downloads and installs the `requests` library (free, open-source).

### Step 5: Run the program
```
python password_checker.py
```
(Use `python3` instead of `python` on Mac/Linux if needed.)

You'll be asked to type a password (it won't show on screen — that's
intentional, for security). Press Enter, and you'll get your full report.

**Tip:** Try it with a deliberately weak password like `password123` first,
to see the warnings in action — then try a strong one like
`Tr0ub4dor&3xyz!` to see the difference.

---

## PART 3 — Uploading this to GitHub

### Step 1: Create a new repository on GitHub
1. Go to **https://github.com** and log in.
2. Click the **+** icon (top right) → **New repository**.
3. Name it `password-strength-checker`.
4. Add a short description, e.g. "A privacy-safe password strength and
   breach checker tool."
5. Keep it **Public** (so it counts toward your hackathon eligibility).
6. **Do NOT** check "Add a README" (you already have one) — leave it empty.
7. Click **Create repository**.

### Step 2: Connect your local folder to GitHub
GitHub will show you a page with commands. In your terminal (still inside
the `password-strength-checker` folder), run these one at a time:

```
git init
git add .
git commit -m "Initial commit: password strength analyzer and breach checker"
git branch -M main
git remote add origin https://github.com/YOUR-USERNAME/password-strength-checker.git
git push -u origin main
```

Replace `YOUR-USERNAME` with your actual GitHub username. GitHub may ask you
to log in via a browser popup the first time — just follow the prompts.

### Step 3: Verify it uploaded
1. Refresh your GitHub repository page in the browser.
2. You should see all your files listed there.
3. Your `README.md` content will automatically display on the main page.

### Step 4: Pin it to your profile (makes it visible immediately)
1. Go to your GitHub profile page (github.com/YOUR-USERNAME).
2. Click **Customize your pins**.
3. Check the box next to `password-strength-checker`.
4. Click **Save**.

---

## How the Breach Check Works (k-Anonymity, explained simply)

Imagine you want to ask "has anyone ever used the password **hunter2**?"
without ever revealing that the password you're curious about is
**hunter2** itself. Here's the trick:

1. Your password is scrambled into a 40-character fingerprint (a SHA-1
   hash). This scrambling is one-way — it can't be reversed back into the
   original password.
2. We only send the **first 5 characters** of that 40-character fingerprint
   to the breach-checking website.
3. The website doesn't know which password you're checking — it just sends
   back a big list (hundreds of entries) of every fingerprint-ending that
   shares those same first 5 characters.
4. Your own computer then checks, locally and privately, whether your full
   fingerprint is anywhere in that list.

This means the breach-check website only ever sees a 5-character fragment
shared by hundreds of unrelated passwords — never enough information to know
which password you actually checked.

## Project structure

```
password-strength-checker/
├── password_checker.py   # main program — fully commented, see PDF for a deep-dive walkthrough
├── requirements.txt        # Python dependencies (just 'requests')
├── README.md                # this file
├── LICENSE                  # MIT license
└── .gitignore                # files Git should ignore
```

## Limitations (good to know, and good talking points for a hackathon demo)

- The "common password" list built into this tool is a small sample
  (~40 entries) for demonstration purposes — production tools use lists
  with millions of entries.
- This tool only checks the password text itself; it doesn't check things
  like whether the password is reused across multiple accounts.
- An internet connection is required for the breach-check portion. If
  there's no connection, the tool still gives you the local strength score
  and clearly tells you the breach check was skipped.

## License
MIT — see [LICENSE](LICENSE) for details.

