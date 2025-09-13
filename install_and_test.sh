#!/bin/bash
# Installation and testing script for Network Threat Detector
# This script handles the complete setup and testing process

echo "🛡️  Network Threat Detector - Installation & Testing"
echo "=================================================="

# Check if Xcode command line tools are installed
if ! xcode-select -p &> /dev/null; then
    echo "⚠️  Xcode command line tools not found. Installing..."
    xcode-select --install
    echo "📋 Please complete the Xcode installation dialog, then run this script again."
    exit 1
fi

# Check Python installation
if ! command -v python3 &> /dev/null; then
    echo "❌ Python 3 not found. Please install Python 3.7 or higher."
    exit 1
fi

echo "✅ Python 3 found: $(python3 --version)"

# Create virtual environment
echo "🐍 Creating Python virtual environment..."
python3 -m venv venv
source venv/bin/activate

# Install dependencies
echo "📦 Installing Python dependencies..."
if pip install -r requirements.txt; then
    echo "✅ Dependencies installed successfully"
else
    echo "⚠️  Some dependencies may have failed to install. Continuing with tests..."
fi

# Run syntax validation
echo ""
echo "🔍 Running syntax validation..."
python test_syntax.py

# Run basic functionality tests
echo ""
echo "🧪 Running basic functionality tests..."
python test_basic.py

# Run demo script
echo ""
echo "🎭 Running demo script..."
echo "4" | python demo.py  # Auto-select mixed threats scenario

# Test interface listing (no sudo required)
echo ""
echo "🌐 Testing network interface detection..."
python main.py --list-interfaces

echo ""
echo "=================================================="
echo "✅ Testing completed!"
echo ""
echo "📋 Next steps:"
echo "   1. Review test results above"
echo "   2. To test packet capture: source venv/bin/activate && sudo python main.py -i <interface> -t 30"
echo "   3. Create GitHub repository and upload files"
echo "   4. Remember to activate virtual environment: source venv/bin/activate"
echo ""
echo "📁 Files ready for GitHub:"
echo "   - main.py (main application)"
echo "   - demo.py (demonstration script)"
echo "   - requirements.txt (dependencies)"
echo "   - README.md (documentation)"
echo "   - LICENSE (MIT license)"
echo "   - setup.py (installation script)"
echo "   - .gitignore (git ignore rules)"
echo "   - TESTING.md (testing guide)"
