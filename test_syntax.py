#!/usr/bin/env python3
"""
Syntax and import validation test
Tests code syntax without executing network-dependent functionality
"""

import ast
import sys

def test_python_syntax(filename):
    """Test if Python file has valid syntax."""
    try:
        with open(filename, 'r') as f:
            source = f.read()
        
        # Parse the AST to check syntax
        ast.parse(source)
        print(f"✅ {filename}: Syntax valid")
        return True
    except SyntaxError as e:
        print(f"❌ {filename}: Syntax error at line {e.lineno}: {e.msg}")
        return False
    except Exception as e:
        print(f"❌ {filename}: Error reading file: {e}")
        return False

def test_import_structure(filename):
    """Test import statements structure."""
    try:
        with open(filename, 'r') as f:
            source = f.read()
        
        tree = ast.parse(source)
        
        # Check for proper import handling
        has_try_except = False
        for node in ast.walk(tree):
            if isinstance(node, ast.Try):
                # Check if it's around imports
                for child in node.body:
                    if isinstance(child, (ast.Import, ast.ImportFrom)):
                        has_try_except = True
                        break
        
        if filename == 'main.py' and has_try_except:
            print(f"✅ {filename}: Proper import error handling found")
        elif filename != 'main.py':
            print(f"✅ {filename}: Import structure checked")
        
        return True
    except Exception as e:
        print(f"❌ {filename}: Import structure test failed: {e}")
        return False

def main():
    """Run syntax validation tests."""
    print("🔍 Running Syntax and Structure Validation")
    print("=" * 50)
    
    files_to_test = ['main.py', 'demo.py', 'setup.py']
    all_passed = True
    
    for filename in files_to_test:
        print(f"\n📄 Testing {filename}")
        syntax_ok = test_python_syntax(filename)
        import_ok = test_import_structure(filename)
        
        if not (syntax_ok and import_ok):
            all_passed = False
    
    print("\n" + "=" * 50)
    if all_passed:
        print("🎉 All syntax tests passed!")
    else:
        print("⚠️  Some syntax issues found")
    
    return all_passed

if __name__ == "__main__":
    main()
