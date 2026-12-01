# Frontend — SecureBank web interface

Flask (Python) interface for the bank's API. It plays the customer's device: it verifies the bank, opens the encrypted channel, keeps the customer's private key and signs payments. All cryptography runs in Python with the `cryptography` library; there is no JavaScript.

## How to start

You need **Python 3.10 to 3.13**. The backend's pinned packages do not install on Python 3.14. Check yours with `python3 --version` (Windows: `py --list`), and use the matching command below (`python3.11`, `python3.12`, ...).

Two terminals are needed, one for the backend and one for the frontend. Start both from the main folder of the repository.

### macOS / Linux

**Terminal 1: backend**

```bash
cd backend
python3.11 -m venv .venv
source .venv/bin/activate
pip install -r requirements.txt
export BANK_KEY_PASSPHRASE="choose-a-long-random-passphrase"
uvicorn app.main:app
```

**Terminal 2: frontend**

```bash
cd frontend
python3.11 -m venv .venv
source .venv/bin/activate
pip install -r requirements.txt
python run.py
```

### Windows (Command Prompt)

**Terminal 1: backend**

```bat
cd backend
py -3.11 -m venv .venv
.venv\Scripts\activate
pip install -r requirements.txt
set BANK_KEY_PASSPHRASE=choose-a-long-random-passphrase
uvicorn app.main:app
```

**Terminal 2: frontend**

```bat
cd frontend
py -3.11 -m venv .venv
.venv\Scripts\activate
pip install -r requirements.txt
python run.py
```

Then open **http://127.0.0.1:3000**. The start page shows the bank server as **online**.

Next time, skip the `venv` and `pip install` lines, and use the same passphrase.

## First try: send $100 from Customer A to Customer B

1. Open **Customer A**, click **Verify the bank and connect**, then **Register** and **Log in**.
2. Do the same for **Customer B** (a second browser window makes it easier to follow). Copy the account number.
3. As Customer A, open **Recipients** and add Customer B's account number.
4. Open **Send money**, send `100.00`, and look at the receipt and at "Behind the scenes".
5. As Customer B, open **Notifications**.

## Pages

| Page | Shows |
|---|---|
| Customer A / Customer B | Two independent devices, each with its own keys and session |
| Secure channel | Certificate checks, handshake signature, session key |
| Register, Log in | Key pair created on the device, customer certificate, password inside the encrypted channel |
| Overview, Send money, Recipients, Transactions, Notifications | The banking functions, with every bank signature verified |
| Keys and certificate, Protocol log | The customer's identity, and every message as the customer and as an eavesdropper see it |
| Attack lab | Real attacks on the running bank, using throwaway `lab_...` customers |
| Backend functions | Every function of the backend's crypto, key and storage modules, run in a sandbox |
| Data at rest | The bank's database and key files as a thief would see them |
| Coverage | Every endpoint and function of the backend, and where it is used |

## Files

| Path | Purpose |
|---|---|
| `run.py` | Starts the website |
| `securebank/client/` | Customer side of the protocol: crypto, certificate checks, key storage, API client |
| `securebank/views.py` | Banking pages |
| `securebank/lab/`, `securebank/lab_views.py` | Demonstration pages |
| `securebank/templates/`, `securebank/static/` | HTML and CSS |
| `data/` | Encrypted private keys and the trusted CA certificate. Created on first use, never committed |

## Tests

With the frontend's environment active, and the backend's `.venv` installed as above:

```bash
pytest
```

The tests start a real backend with a throwaway database; nothing has to be running.

## If something does not work

| Problem | Solution |
|---|---|
| Installing `pydantic-core` fails | You are on Python 3.14. Use 3.10 to 3.13. |
| The start page shows the bank as offline | The backend is not running. Start terminal 1. |
| The backend stops with a password or decryption error | `BANK_KEY_PASSPHRASE` is not the one used the first time. |
| "Pinned fingerprint differs" when connecting | The bank's data was deleted, so it has a new CA. On the Secure channel page, open "The bank was reinstalled with a new CA" and remove the trust anchor. Then register again. |
| Port 3000 is in use | Set `FRONTEND_PORT` to another port before `python run.py`. |
| Port 8000 is in use | Start the backend with `uvicorn app.main:app --port 8001` and set `BANK_API_URL=http://127.0.0.1:8001` for the frontend. |
