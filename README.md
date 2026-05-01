# SafeMsg (Server + Client)

SafeMsg checks messages for phishing risk. You send a message and get a 0-100 score with an explanation.

## Run server

From the project root:

```bash
pip install -r requirements.txt
python server/run.py
```

Server: https://127.0.0.1:5000.  
From another device on the same network, use: `https://[Machine IP]:5000`.
**Important:** the server uses a self-signed cert (`ssl_context="adhoc"`), so your browser may show a warning on first use.

To run without HTTPS (HTTP only):

```bash
python server/run.py --http
```

If you use `--http`, point the client at `http://...` (not `https://...`) so the browser does not speak TLS to a plain-HTTP server.

Debug mode (off by default):

```bash
python server/run.py --debug
```

- **GET /server-status** - health check
- **POST /check-msg** - body: `{"text": "message", "timestamp": "...", "client_id": "..."}` and returns `{ "request_id", "score", "color", "status", "explanation", "details" }`

### Runtime files (under `safemsg_data`)

The server writes runtime files to `server/safemsg_data/`:
- Log file: `server/safemsg_data/phishing_server.log`
- Message cache DB: `server/safemsg_data/message_cache.sqlite` (SQLCipher-encrypted SQLite)
  The cache stores hashes of message text plus saved results, so scanning the same text again is faster.
  Encryption key: set env `MESSAGE_CACHE_DB_PASSWORD`, or the dev default in `server/phishing_server/config.py` is used. If you change the key, delete the old DB file or the server cannot open it.


## Run client

The client is just a folder of HTML/CSS/JS files, so you can serve it with a simple static web server.

```bash
cd client
python -m http.server 5173
```

Open: http://127.0.0.1:5173

## How scoring works

When you call `POST /check-msg`, the server runs these scanners:
- `WordScanner`: finds suspicious words and gives them weights.
- `LinkScanner`: checks links (shorteners, redirects, SSRF safety, HTML phishing signs).
- `TextClassifierScanner` (ML): uses a trained model and adds an ML risk signal.

`MessageAnalyzer` collects all findings, then `RiskScorer` builds:
- `score` (0-100): the **largest** of the word, link, and ML sub-scores (each capped at 100)
- `status`: `OK` if score <= 30, otherwise `WARNING` (unless validation/server error -> `ERROR`)
- `color`: green if score <= 30, orange if <= 70, red if higher (errors are red)
- `explanation` + `details` (human-readable findings)

The server also uses `MessageCache` (encrypted SQLite) to reuse results for the same message text (by hash), so repeat checks are faster.

### LinkScanner details

Run tests: `cd server && python -m pytest tests/test_link_scanner.py -v`.

### ML model

The ML scanner expects `ml/phishing_tfidf_lr.joblib`.  
If the file is missing or invalid, the server still works (ML scanner is skipped).
For full ML steps (download dataset, checks, training, inspection), see [ml/README.md](ml/README.md).

## Project structure

```text
SafeMsg/
├─ server/
│  ├─ run.py                         # starts the server
│  ├─ phishing_server/
│  │  ├─ app_factory.py              # builds the Flask app, routes, scanners, and cache
│  │  ├─ config.py                   # main constants and paths
│  │  ├─ api/
│  │  │  └─ dto.py                   # request/response for client-server communication
│  │  ├─ engine/
│  │  │  ├─ analyzer.py              # runs scanners and collects findings
│  │  │  ├─ evidence.py              # aggregate scan findings for one message
│  │  │  ├─ findings.py              # finding types and finding object
│  │  │  ├─ message_cache.py         # message cache in SQLite
│  │  │  └─ scorer.py                # builds final score and explanation
│  │  ├─ scanners/
│  │  │  ├─ base.py                  # base scanner interface
│  │  │  ├─ word.py                  # suspicious words scanner
│  │  │  ├─ link.py                  # links scanner (redirect + HTML checks, SSRF-safe)
│  │  │  ├─ link_config.py           # link scanner settings
│  │  │  └─ text_classifier.py       # ML scanner (loads trained model)
│  │  └─ utils/
│  │     ├─ logger.py                # logging setup
│  │     └─ text.py                  # normalize/tokenize helpers
│  ├─ tests/
│  │  └─ test_link_scanner.py        # link scanner tests
│  └─ safemsg_data/                  # runtime files (created automatically)
│     ├─ phishing_server.log         # logs
│     └─ message_cache.sqlite        # cache database
├─ client/
│  ├─ index.html                     # main UI page
│  ├─ css/styles.css                 # styles
│  └─ js/app.js                      # API calls and rendering
├─ ml/
│  ├─ README.md                      # ML guide
│  ├─ train_phishing_model.py        # train the phishing model
│  ├─ inspect_top_phishing_terms.py  # inspect top words/phrases from model
│  ├─ install_database/
│  │  ├─ install_database.py         # download dataset from Kaggle
│  │  └─ database-sanity-check.py    # quick dataset checks
│  ├─ database/
│  │  └─ Phishing_Email.csv          # main training dataset file
│  └─ out/                           # generated outputs (top terms/phrases exports)
└─ requirements.txt
```
