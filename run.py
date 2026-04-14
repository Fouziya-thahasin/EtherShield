"""
SpamShield AI v2 Launcher
"""
import subprocess, sys, time, webbrowser, os, threading

def install_deps():
    print("📦 Checking dependencies...")
    try:
        import flask, flask_socketio, sklearn, numpy, aiosmtpd
        print("   ✓ All dependencies found\n")
    except ImportError:
        print("   Installing required packages...")
        subprocess.check_call([sys.executable, "-m", "pip", "install", "-r", "requirements.txt", "-q"])
        print("   ✓ Done\n")

def open_tabs():
    time.sleep(2.5)
    print("🌐 Opening browser tabs...")
    webbrowser.open("http://localhost:5000")
    time.sleep(0.5)
    webbrowser.open("http://localhost:5000/shield")
    print("   ✓ Tabs opened\n")

if __name__ == "__main__":
    os.chdir(os.path.dirname(os.path.abspath(__file__)))
    print("\n" + "━"*58)
    print("  🛡️  SpamShield AI v2 — Email Threat Detection System")
    print("━"*58)
    install_deps()
    print("🚀 Starting server...")
    threading.Thread(target=open_tabs, daemon=True).start()
    from app import socketio, app
    print("\n" + "═"*58)
    print("  📬  Inbox:      http://localhost:5000")
    print("  🛡️  Shield:     http://localhost:5000/shield")
    print("  📡  Simulator:  http://localhost:5000/simulator")
    print("  📨  SMTP:       localhost:2525")
    print("  Press Ctrl+C to stop")
    print("═"*58 + "\n")
    socketio.run(app, debug=False, port=5000, allow_unsafe_werkzeug=True)
