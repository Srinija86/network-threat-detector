# Quick Setup Guide

## Environment Setup (Required)

### 1. Install Homebrew (if not already installed)
```bash
/bin/bash -c "$(curl -fsSL https://raw.githubusercontent.com/Homebrew/install/HEAD/install.sh)"
```

### 2. Add Homebrew to PATH
```bash
echo 'eval "$(/opt/homebrew/bin/brew shellenv)"' >> ~/.zprofile
eval "$(/opt/homebrew/bin/brew shellenv)"
```

### 3. Install Python
```bash
brew install python
```

### 4. Run Automated Setup
```bash
chmod +x install_and_test.sh
./install_and_test.sh
```

## Manual Setup (Alternative)

```bash
# Create virtual environment
python3 -m venv venv
source venv/bin/activate

# Install dependencies
pip install -r requirements.txt

# Run tests
python test_basic.py
python demo.py
python main.py --list-interfaces
```

## Usage

### Activate Environment (Always Required)
```bash
source venv/bin/activate
```

### Run Demo
```bash
python demo.py
```

### Run Network Monitor (Requires sudo)
```bash
sudo python main.py -i en0 -t 30
```

### List Network Interfaces
```bash
python main.py --list-interfaces
```

## Project Structure
```
network-threat-detector/
├── venv/                   # Virtual environment (created during setup)
├── main.py                 # Main application
├── demo.py                 # Demo script
├── test_basic.py           # Core tests
├── test_syntax.py          # Syntax validation
├── install_and_test.sh     # Automated setup
├── requirements.txt        # Dependencies
├── README.md              # Full documentation
├── TESTING.md             # Testing guide
├── LICENSE                # MIT license
├── setup.py               # Package installer
└── .gitignore             # Git ignore rules
```

## Troubleshooting

**"command not found: brew"**
- Run the Homebrew installation command above
- Restart your terminal

**"externally-managed-environment"**
- Use virtual environment (automated in install script)

**"Permission denied" for packet capture**
- Use `sudo` for network monitoring features

**Python version issues**
- Ensure Python 3.7+ is installed via Homebrew
