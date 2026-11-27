#!/usr/bin/env bash
# Northbridge University vulnerable lab - installer for Kali / Debian / Ubuntu
set -e
cd "$(dirname "$0")"

if ! command -v python3 >/dev/null; then
  echo "[!] python3 not found. Install it with: sudo apt install python3 python3-venv"; exit 1
fi
if ! python3 -c "import venv" 2>/dev/null; then
  echo "[*] Installing python3-venv (needs sudo)..."
  sudo apt update && sudo apt install -y python3-venv
fi
command -v ping >/dev/null || { echo "[*] Installing ping..."; sudo apt install -y iputils-ping; }

echo "[*] Creating virtual environment..."
python3 -m venv venv
./venv/bin/pip install --upgrade pip -q
./venv/bin/pip install -r requirements.txt -q

cat > run.sh <<'RUN'
#!/usr/bin/env bash
cd "$(dirname "$0")"
exec ./venv/bin/python3 app.py "$@"
RUN
chmod +x run.sh

echo
echo "[+] Installed. Start the lab with:  ./run.sh"
echo "    Then open http://127.0.0.1:5000"
echo "    Options: ./run.sh --reset | --port 8080"
