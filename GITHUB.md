# Upload MONNIX LAB to GitHub from Termux

Account: **monhiphopunderground@gmail.com** (sign in with this email on github.com; if you have no account yet, sign up at https://github.com/signup first).

## 1. Install git + GitHub CLI
```sh
pkg update -y && pkg install -y git gh
```

## 2. Log in: `gh auth login`
```sh
gh auth login
```
Answer the prompts:

| Prompt | Choose |
|---|---|
| Where do you use GitHub? | `GitHub.com` |
| Preferred protocol for Git operations | `HTTPS` |
| Authenticate Git with your GitHub credentials? | `Y` |
| How would you like to authenticate? | `Login with a web browser` |

`gh` prints a one-time code (e.g. `ABCD-1234`). Copy it, open **https://github.com/login/device** in your phone browser, sign in with **monhiphopunderground@gmail.com**, paste the code and press **Authorize**. Back in Termux the login finishes by itself.

Alternative (no browser flow): create a token at https://github.com/settings/tokens (scopes `repo`, `read:org`), then
```sh
gh auth login --with-token      # paste the token, press Enter, then Ctrl+D
```
Check: `gh auth status`

## 3. Tell git who you are
```sh
git config --global user.email "monhiphopunderground@gmail.com"
git config --global user.name  "YOUR-NAME"      # replace with your name or GitHub username
git config --global init.defaultBranch main
```
If GitHub rejects the push with `GH007: private email`, either turn off *Keep my email addresses private* in https://github.com/settings/emails, or use the `ID+username@users.noreply.github.com` address shown there.

## 4. Unzip, commit, create the repo, push
```sh
cd ~                       # or wherever the zip is, e.g. ~/storage/downloads
unzip MONNIX-LAB-v9.zip
cd MONNIX-LAB-v9
chmod +x install.sh start.sh

git init
git add .
git commit -m "MONNIX LAB v9"

gh repo create MONNIX-LAB --private --source=. --remote=origin --push
```
Use `--public` instead of `--private` if you want it public. Your repo will be at `https://github.com/<your-username>/MONNIX-LAB`.

### Already created the repo on github.com?
```sh
git remote add origin https://github.com/<your-username>/MONNIX-LAB.git
git branch -M main
git push -u origin main
```

## 5. Later updates
```sh
git add -A && git commit -m "update" && git push
```

## 6. Install from GitHub on any device
```sh
git clone https://github.com/<your-username>/MONNIX-LAB.git
cd MONNIX-LAB && chmod +x install.sh && ./install.sh
```
(For a private repo, run `gh auth login` on that device first.)

## Troubleshooting
- `gh: command not found` → `pkg install gh`
- `could not open a browser` → open https://github.com/login/device manually and enter the code.
- `Permission denied` / `Authentication failed` → `gh auth logout && gh auth login`, or `gh auth setup-git`.
- Never paste your GitHub password into Termux; GitHub no longer accepts passwords for git. Use the browser flow or a token.
