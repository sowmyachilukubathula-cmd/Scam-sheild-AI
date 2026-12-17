# Scam Shield AI — Starter Prototype

A beginner-friendly hackathon prototype built with HTML, CSS, JavaScript and Python Flask.

## Features in this starter
- URL, message and email scan modes
- Rule-based warning pattern detection
- Risk estimate from 0–100
- Explanations and safety advice
- Responsive dashboard UI

## Run locally

1. Install Python 3.10 or later.
2. Open a terminal in this project folder.
3. Create and activate a virtual environment (recommended).

   Windows:
   ```bash
   py -m venv venv
   venv\Scripts\activate
   ```

   macOS/Linux:
   ```bash
   python3 -m venv venv
   source venv/bin/activate
   ```

4. Install dependencies:
   ```bash
   pip install -r requirements.txt
   ```

5. Start the server:
   ```bash
   python app.py
   ```

6. Open http://127.0.0.1:5000 in your browser.

## API
POST `/api/scan`

JSON body:
```json
{
  "type": "message",
  "content": "Your account is blocked. Verify now."
}
```

Supported types: `url`, `message`, `email`.

## Important limitations
This version uses simple keyword and URL-structure rules. It is not a trained AI model, does not visit URLs, and does not query live threat-intelligence databases. Scores are estimates and a low score does not mean content is safe. Do not submit real passwords, OTPs, financial information or private emails.

## Suggested next hackathon upgrades
1. Add a trusted URL reputation API (check its terms and rate limits).
2. Add a small labelled dataset and evaluate a text-classification model.
3. Store user-submitted scam reports with consent and abuse controls.
4. Add tests for legitimate and suspicious examples.

## Demo Video

[Watch Scam Shield AI Demo](https://github.com/sowmyachilukubathula-cmd/Scam-sheild-AI/blob/main/sheild.mp4)
