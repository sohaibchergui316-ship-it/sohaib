# Sohaib's Chess

A browser chess game by Sohaib Chergui. Play locally against another person or against the computer.

## Run on your computer

Open this folder in VS Code, then run these commands in the terminal:

```powershell
python -m venv .venv
.\.venv\Scripts\Activate.ps1
python -m pip install -r requirements.txt
python app.py
```

Open http://127.0.0.1:5000 in your browser. If PowerShell blocks activation, run `python -m pip install -r requirements.txt` with the project interpreter instead.

## Publish online with Vercel

1. From this project folder, run `npx vercel@latest` and follow the prompts to sign in and create a Vercel project.
2. In the Vercel project settings, add a `SECRET_KEY` environment variable for Production. Use a long, random value; do not commit it to this repository.
3. Run `npx vercel@latest --prod` and open the production URL printed by the command.

Vercel hosts the deployment independently of your computer. Availability, cold starts, and usage limits depend on your Vercel plan; no hosting provider can guarantee that a site stays online forever.

The app uses a signed browser session to keep each game's move list separate. A new game starts if the browser session is cleared.