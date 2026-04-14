"""
SpamShield AI v2 - Production-Grade Email Threat Detection
- Real Naive Bayes ML classifier (trained on startup)
- SQLite persistence
- Real SMTP receiver (port 2525)
- WebSocket real-time updates
- Gmail-style inbox + threat dashboard
"""

from flask import Flask, render_template, jsonify, request
from flask_socketio import SocketIO, emit
import threading
import time
import json
import re
import math
import sqlite3
import os
import asyncio
import email
from datetime import datetime
from email.policy import default as email_policy
import random

# ── ML imports ──────────────────────────────────────────────────────────────
from sklearn.naive_bayes import MultinomialNB
from sklearn.feature_extraction.text import TfidfVectorizer
from sklearn.pipeline import Pipeline
from sklearn.metrics import accuracy_score
import numpy as np

app = Flask(__name__)
app.config['SECRET_KEY'] = 'spamshield-v2-2025'
socketio = SocketIO(app, cors_allowed_origins="*")

DB_PATH = os.path.join(os.path.dirname(__file__), 'spamshield.db')

# ── DATABASE ─────────────────────────────────────────────────────────────────

def init_db():
    conn = sqlite3.connect(DB_PATH)
    c = conn.cursor()
    c.execute('''CREATE TABLE IF NOT EXISTS emails (
        id INTEGER PRIMARY KEY AUTOINCREMENT,
        sender TEXT,
        subject TEXT,
        body TEXT,
        timestamp TEXT,
        is_spam INTEGER,
        spam_score REAL,
        confidence REAL,
        category TEXT,
        threat_level TEXT,
        verdict TEXT,
        red_flags TEXT,
        layer_scores TEXT,
        attack_type TEXT,
        is_read INTEGER DEFAULT 0,
        is_starred INTEGER DEFAULT 0,
        source TEXT DEFAULT 'simulator'
    )''')
    c.execute('''CREATE TABLE IF NOT EXISTS stats (
        key TEXT PRIMARY KEY,
        value INTEGER DEFAULT 0
    )''')
    # Init stats
    for key in ['total','spam','legitimate','phishing','advance_fee','financial_scam',
                'health_spam','malware','romance_scam','lottery','blocked',
                'true_positive','true_negative','false_positive','false_negative']:
        c.execute('INSERT OR IGNORE INTO stats (key,value) VALUES (?,0)', (key,))
    conn.commit()
    conn.close()

def get_db():
    conn = sqlite3.connect(DB_PATH)
    conn.row_factory = sqlite3.Row
    return conn

def db_get_stats():
    conn = get_db()
    rows = conn.execute('SELECT key, value FROM stats').fetchall()
    conn.close()
    return {r['key']: r['value'] for r in rows}

def db_increment(key, amount=1):
    conn = get_db()
    conn.execute('UPDATE stats SET value = value + ? WHERE key = ?', (amount, key))
    conn.commit()
    conn.close()

def db_reset_stats():
    conn = get_db()
    conn.execute('UPDATE stats SET value = 0')
    conn.commit()
    conn.close()

def db_save_email(email_obj):
    conn = get_db()
    a = email_obj['analysis']
    c = conn.execute('''INSERT INTO emails
        (sender,subject,body,timestamp,is_spam,spam_score,confidence,category,
         threat_level,verdict,red_flags,layer_scores,attack_type,source)
        VALUES (?,?,?,?,?,?,?,?,?,?,?,?,?,?)''', (
        email_obj['sender'], email_obj['subject'], email_obj['body'],
        email_obj['timestamp'],
        1 if a['is_spam'] else 0,
        a['spam_score'], a['confidence'], a['category'],
        a['threat_level'], a['verdict'],
        json.dumps(a['red_flags']), json.dumps(a['layer_scores']),
        email_obj.get('attack_type','unknown'),
        email_obj.get('source','simulator')
    ))
    row_id = c.lastrowid
    conn.commit()
    conn.close()
    return row_id

def db_get_emails(limit=200, filter_type=None, threat_level=None):
    conn = get_db()
    query = 'SELECT * FROM emails'
    params = []
    conditions = []
    if filter_type == 'spam':
        conditions.append('is_spam = 1')
    elif filter_type == 'clean':
        conditions.append('is_spam = 0')
    if threat_level and threat_level != 'all':
        conditions.append('threat_level = ?')
        params.append(threat_level.upper())
    if conditions:
        query += ' WHERE ' + ' AND '.join(conditions)
    query += ' ORDER BY id DESC LIMIT ?'
    params.append(limit)
    rows = conn.execute(query, params).fetchall()
    conn.close()
    result = []
    for r in rows:
        d = dict(r)
        d['red_flags'] = json.loads(d['red_flags'] or '[]')
        d['layer_scores'] = json.loads(d['layer_scores'] or '{}')
        d['is_spam'] = bool(d['is_spam'])
        d['is_read'] = bool(d['is_read'])
        d['is_starred'] = bool(d['is_starred'])
        result.append(d)
    return result

def db_mark_read(email_id):
    conn = get_db()
    conn.execute('UPDATE emails SET is_read = 1 WHERE id = ?', (email_id,))
    conn.commit()
    conn.close()

def db_toggle_star(email_id):
    conn = get_db()
    conn.execute('UPDATE emails SET is_starred = CASE WHEN is_starred=1 THEN 0 ELSE 1 END WHERE id = ?', (email_id,))
    conn.commit()
    conn.close()

def db_delete_email(email_id):
    conn = get_db()
    conn.execute('DELETE FROM emails WHERE id = ?', (email_id,))
    conn.commit()
    conn.close()

def db_clear_all():
    conn = get_db()
    conn.execute('DELETE FROM emails')
    conn.commit()
    conn.close()
    db_reset_stats()

# ── REAL ML ENGINE ────────────────────────────────────────────────────────────

TRAINING_DATA = [
    # SPAM examples
    ("free money win cash prize claim your reward", 1),
    ("congratulations you have been selected winner", 1),
    ("wire transfer western union bitcoin investment opportunity", 1),
    ("double your money guaranteed returns no risk act now", 1),
    ("limited time exclusive deal 100% free offer expires", 1),
    ("verify your account suspended account click here immediately", 1),
    ("confirm your identity unusual activity security alert update payment", 1),
    ("your account has been login attempt reset password urgent", 1),
    ("immediately expires last chance final notice action required", 1),
    ("respond within 24 hours nigerian prince inheritance funds", 1),
    ("confidential business secret funds beneficiary foreign funds transfer", 1),
    ("million dollars lose weight fast diet pill no prescription", 1),
    ("cheap medication buy cialis buy viagra pharmacy online enlarge", 1),
    ("dear friend dear user you have been selected gift card", 1),
    ("you are a winner claim prize lottery jackpot ticket draw", 1),
    ("hello dear lonely beautiful woman meet love relationship dating", 1),
    ("malware download exe zip invoice attachment click open document", 1),
    ("phishing account verify login credentials stolen data breach", 1),
    ("advance fee scam prince money transfer beneficiary confidential", 1),
    ("romance scam military overseas love connection relationship", 1),
    ("free gift iphone macbook claim reward limited offer today", 1),
    ("bitcoin crypto investment guaranteed profit no risk deposit", 1),
    ("urgent response required immediately your account suspended", 1),
    ("click here now special offer expires today act fast", 1),
    ("congratulations selected prize pool raffle winner announcement", 1),
    ("earn money home part time easy income online work", 1),
    ("prescription drugs cheap online pharmacy no doctor needed", 1),
    ("bank account information verify details update billing payment", 1),
    ("inheritance unclaimed funds million beneficiary contact agent", 1),
    ("weight loss miracle pill results guaranteed money back", 1),

    # HAM examples
    ("meeting project team follow up attached proposal quarterly", 0),
    ("schedule conference deadline report please find as discussed", 0),
    ("thank you for invoice billing payment receipt order confirmation", 0),
    ("pull request code review github merge branch commit changes", 0),
    ("team lunch rsvp friday celebrate product launch achievement", 0),
    ("speaker confirmation techsummit presentation slides guidelines", 0),
    ("cloud hosting invoice november services account dashboard", 0),
    ("follow up q4 project proposal board meeting timeline budget", 0),
    ("hi team reminder meeting agenda action items notes attached", 0),
    ("performance review feedback goals objectives next quarter", 0),
    ("customer support ticket resolved escalation status update", 0),
    ("newsletter subscription weekly digest updates articles", 0),
    ("onboarding new employee welcome orientation schedule training", 0),
    ("security patch update software release notes version", 0),
    ("annual report shareholder earnings revenue profit loss", 0),
    ("job application position applied resume interview schedule", 0),
    ("project deadline milestone deliverable stakeholder review", 0),
    ("server monitoring alert cpu memory disk threshold exceeded", 0),
    ("password reset request account access two factor authentication", 0),
    ("order shipped tracking number estimated delivery address", 0),
    ("webinar registration link join session topic speaker agenda", 0),
    ("office closed holiday schedule reminder team notification", 0),
    ("budget approval request department expense reimbursement", 0),
    ("legal contract agreement terms conditions signature required", 0),
    ("product feedback survey user experience improvement suggestions", 0),
    ("data analysis results report findings recommendations next steps", 0),
    ("technical documentation api endpoint integration guide", 0),
    ("marketing campaign metrics roi conversion click through rate", 0),
    ("software demo request trial period features pricing plans", 0),
    ("compliance audit internal policy procedures documentation review", 0),
]

class SpamShieldML:
    def __init__(self):
        self.pipeline = Pipeline([
            ('tfidf', TfidfVectorizer(
                ngram_range=(1, 3),
                max_features=5000,
                min_df=1,
                sublinear_tf=True
            )),
            ('clf', MultinomialNB(alpha=0.1))
        ])
        self.is_trained = False
        self.train_accuracy = 0.0
        self._train()

        # Rule-based layers (kept for ensemble)
        self.spam_lexicon = {
            "free money": 0.95, "cash prize": 0.93, "winner": 0.78,
            "congratulations you": 0.85, "claim your": 0.82,
            "wire transfer": 0.88, "western union": 0.91, "bitcoin": 0.65,
            "investment opportunity": 0.79, "double your money": 0.97,
            "guaranteed returns": 0.92, "no risk": 0.88, "act now": 0.75,
            "limited time": 0.72, "exclusive deal": 0.70, "100% free": 0.89,
            "verify your account": 0.91, "suspended account": 0.93,
            "click here immediately": 0.87, "confirm your identity": 0.85,
            "unusual activity": 0.80, "security alert": 0.74,
            "update your payment": 0.89, "your account has been": 0.77,
            "login attempt": 0.72, "reset your password": 0.60,
            "urgent": 0.68, "immediately": 0.62, "expires in": 0.71,
            "last chance": 0.79, "final notice": 0.83, "action required": 0.75,
            "respond within": 0.77, "24 hours": 0.65,
            "nigerian prince": 0.99, "inheritance funds": 0.95,
            "confidential business": 0.88, "secret funds": 0.92,
            "beneficiary": 0.79, "foreign funds": 0.91,
            "transfer funds": 0.87, "million dollars": 0.86,
            "lose weight fast": 0.94, "diet pill": 0.91, "no prescription": 0.89,
            "cheap medication": 0.88, "buy cialis": 0.97, "buy viagra": 0.97,
            "pharmacy online": 0.86, "enlarge": 0.90,
            "unsubscribe": 0.35, "opt out": 0.30, "dear friend": 0.71,
            "dear user": 0.74, "dear customer": 0.55, "hello dear": 0.80,
            "greetings": 0.42, "you have been selected": 0.88,
            "you are a winner": 0.93, "gift card": 0.72,
        }
        self.ham_signals = {
            "meeting": -0.3, "project": -0.35, "team": -0.3, "report": -0.3,
            "schedule": -0.25, "follow up": -0.2, "attached": -0.15,
            "regarding": -0.2, "please find": -0.25, "as discussed": -0.3,
            "thank you for": -0.2, "invoice": -0.15, "proposal": -0.25,
            "deadline": -0.2, "conference": -0.3, "quarterly": -0.3,
        }

    def _train(self):
        texts = [t for t, _ in TRAINING_DATA]
        labels = [l for _, l in TRAINING_DATA]
        self.pipeline.fit(texts, labels)
        preds = self.pipeline.predict(texts)
        self.train_accuracy = accuracy_score(labels, preds)
        self.is_trained = True
        print(f"[ML] Model trained. Training accuracy: {self.train_accuracy:.1%}")

    def analyze(self, email_data):
        subject = email_data.get('subject', '').lower()
        body = email_data.get('body', '').lower()
        sender = email_data.get('sender', '').lower()
        full_text = f"{subject} {body}"

        # Layer 1: Naive Bayes ML score
        ml_proba = self.pipeline.predict_proba([full_text])[0]
        ml_score = float(ml_proba[1])  # probability of spam

        # Layer 2: Lexical rule score
        lexical = self._lexical_score(full_text)

        # Layer 3: Heuristic patterns
        heuristic = self._heuristic_score(subject, body, sender)

        # Layer 4: Entropy
        entropy = self._entropy_score(body)

        # Layer 5: Structural
        structural = self._structural_score(subject, body)

        # Layer 6: Sender reputation
        sender_score = self._sender_score(sender)

        scores = {
            'naive_bayes': ml_score,
            'lexical': lexical,
            'heuristic': heuristic,
            'entropy': entropy,
            'structural': structural,
            'sender': sender_score,
        }

        # Weighted ensemble — ML gets highest weight
        weights = {
            'naive_bayes': 0.40,
            'lexical': 0.25,
            'heuristic': 0.15,
            'entropy': 0.08,
            'structural': 0.07,
            'sender': 0.05,
        }

        final_score = sum(scores[k] * weights[k] for k in scores)
        final_score = max(0.0, min(1.0, final_score))

        category = self._classify_category(full_text, sender)
        confidence = self._calculate_confidence(scores, final_score)
        red_flags = self._extract_red_flags(full_text, sender, scores)

        return {
            'spam_score': round(final_score, 3),
            'is_spam': final_score > 0.5,
            'confidence': round(confidence, 1),
            'category': category,
            'layer_scores': {k: round(v, 3) for k, v in scores.items()},
            'red_flags': red_flags,
            'verdict': self._verdict(final_score),
            'threat_level': self._threat_level(final_score),
            'ml_accuracy': round(self.train_accuracy * 100, 1),
        }

    def _lexical_score(self, text):
        score = 0.5
        for phrase, weight in self.spam_lexicon.items():
            if phrase in text:
                score += (weight - 0.5) * 0.3
        for phrase, weight in self.ham_signals.items():
            if phrase in text:
                score += weight * 0.2
        return max(0, min(1, score))

    def _heuristic_score(self, subject, body, sender):
        score = 0.0
        caps_ratio = sum(1 for c in subject if c.isupper()) / max(len(subject), 1)
        if caps_ratio > 0.5 and len(subject) > 5:
            score += 0.3
        excl = subject.count('!') + body.count('!')
        dollar = subject.count('$') + body.count('$')
        if excl > 2: score += min(0.3, excl * 0.05)
        if dollar > 1: score += min(0.25, dollar * 0.08)
        url_pattern = re.compile(r'http[s]?://(?:[a-zA-Z]|[0-9]|[$-_@.&+])+')
        urls = url_pattern.findall(body)
        suspicious_tlds = ['.xyz', '.tk', '.ml', '.ga', '.cf', '.click', '.download']
        for url in urls:
            if any(tld in url for tld in suspicious_tlds):
                score += 0.4
            if re.search(r'\d{1,3}\.\d{1,3}\.\d{1,3}\.\d{1,3}', url):
                score += 0.5
        if len(urls) > 3:
            score += 0.2
        if re.search(r'\d{4,}@', sender):
            score += 0.25
        return min(1.0, score)

    def _entropy_score(self, text):
        if not text: return 0.5
        freq = {}
        for c in text:
            freq[c] = freq.get(c, 0) + 1
        entropy = -sum((v/len(text)) * math.log2(v/len(text)) for v in freq.values())
        normalized = entropy / 6.0
        distance_from_normal = abs(normalized - 0.75)
        return min(1.0, distance_from_normal * 2)

    def _structural_score(self, subject, body):
        score = 0.0
        word_count = len(body.split())
        if word_count < 10: score += 0.2
        if word_count > 1000: score += 0.15
        if '<html' in body or '<img' in body or 'style=' in body:
            score += 0.1
        if re.search(r'[A-Z0-9]{10,}', subject):
            score += 0.2
        if not subject or len(subject) < 2:
            score += 0.15
        return min(1.0, score)

    def _sender_score(self, sender):
        score = 0.0
        suspicious_domains = ['tempmail','guerrillamail','mailinator','throwaway',
                               'yopmail','trashmail','fakeinbox','spam4']
        if any(d in sender for d in suspicious_domains):
            score += 0.8
        if re.search(r'@(gmail|yahoo|hotmail|outlook)\.com', sender):
            score += 0.05
        if '@' not in sender:
            score += 0.4
        return min(1.0, score)

    def _classify_category(self, text, sender):
        categories = {
            "phishing": ["verify","account","suspended","click here","confirm","password","login","security alert","unusual activity"],
            "advance_fee": ["nigerian","inheritance","beneficiary","transfer funds","foreign funds","million dollars","confidential"],
            "financial_scam": ["investment","guaranteed returns","double your money","bitcoin","crypto","wire transfer","prize","winner"],
            "health_spam": ["diet","weight loss","pill","medication","pharmacy","enlarge","prescription"],
            "malware": ["download","attachment","invoice attached","document","exe","zip file","click to open"],
            "romance_scam": ["lonely","beautiful woman","meet me","love you","beautiful man","relationship","dating"],
            "lottery": ["lottery","jackpot","ticket","draw","selected","prize pool","raffle"],
        }
        scores = {cat: 0 for cat in categories}
        for cat, keywords in categories.items():
            for kw in keywords:
                if kw in text:
                    scores[cat] += 1
        best = max(scores, key=scores.get)
        return best if scores[best] > 0 else "legitimate"

    def _calculate_confidence(self, scores, final_score):
        # Real confidence: based on ML score distance from boundary + layer agreement
        ml = scores['naive_bayes']
        distance_from_boundary = abs(ml - 0.5) * 2  # 0–1
        high_agree = sum(1 for v in scores.values() if v > 0.6)
        low_agree = sum(1 for v in scores.values() if v < 0.4)
        agreement = max(high_agree, low_agree) / len(scores)
        confidence = 50 + (distance_from_boundary * 30) + (agreement * 20)
        if final_score > 0.9 or final_score < 0.1:
            confidence = min(99, confidence + 8)
        return min(99, max(51, confidence))

    def _extract_red_flags(self, text, sender, scores):
        flags = []
        if scores['sender'] > 0.3: flags.append("Suspicious sender domain")
        if scores['lexical'] > 0.7: flags.append("High-risk spam vocabulary")
        if scores['heuristic'] > 0.5: flags.append("Manipulative language patterns")
        if scores['structural'] > 0.5: flags.append("Abnormal email structure")
        if scores['naive_bayes'] > 0.8: flags.append("ML classifier: high spam probability")
        if "click here" in text: flags.append("Forced click-through attempt")
        if re.search(r'\$\d+', text): flags.append("Monetary lure detected")
        if "urgent" in text or "immediately" in text: flags.append("False urgency tactics")
        if scores['entropy'] > 0.6: flags.append("Irregular character entropy")
        return flags[:6]

    def _verdict(self, score):
        if score > 0.85: return "SPAM — HIGH RISK"
        if score > 0.65: return "SPAM — LIKELY"
        if score > 0.50: return "SPAM — POSSIBLE"
        if score > 0.35: return "LEGITIMATE — UNCERTAIN"
        return "LEGITIMATE — CLEAN"

    def _threat_level(self, score):
        if score > 0.85: return "CRITICAL"
        if score > 0.65: return "HIGH"
        if score > 0.50: return "MEDIUM"
        if score > 0.35: return "LOW"
        return "NONE"

# ── SMTP RECEIVER ─────────────────────────────────────────────────────────────

class SMTPReceiver:
    """Simple async SMTP server on port 2525"""
    def __init__(self, ai_engine):
        self.ai = ai_engine
        self.running = False
        self.server = None

    def start(self):
        try:
            import aiosmtpd
            self.running = True
            t = threading.Thread(target=self._run_smtp, daemon=True)
            t.start()
            print("[SMTP] Receiver started on port 2525")
        except ImportError:
            print("[SMTP] aiosmtpd not installed — SMTP receiver disabled")
            print("       Install with: pip install aiosmtpd")

    def _run_smtp(self):
        try:
            import asyncio
            from aiosmtpd.controller import Controller
            from aiosmtpd.handlers import AsyncMessage

            ai_ref = self.ai

            class SpamHandler(AsyncMessage):
                async def handle_message(self, message):
                    sender = message.get('From', 'unknown@smtp.local')
                    subject = message.get('Subject', '(no subject)')
                    body = ''
                    if message.is_multipart():
                        for part in message.walk():
                            if part.get_content_type() == 'text/plain':
                                body = part.get_payload(decode=True).decode('utf-8', errors='replace')
                                break
                    else:
                        body = message.get_payload(decode=True).decode('utf-8', errors='replace')

                    email_data = {'sender': sender, 'subject': subject, 'body': body}
                    analysis = ai_ref.analyze(email_data)

                    email_obj = {
                        'sender': sender, 'subject': subject, 'body': body,
                        'timestamp': datetime.now().strftime('%Y-%m-%d %H:%M:%S'),
                        'analysis': analysis, 'attack_type': analysis['category'],
                        'source': 'smtp'
                    }
                    process_incoming_email(email_obj)

            loop = asyncio.new_event_loop()
            asyncio.set_event_loop(loop)
            controller = Controller(SpamHandler(), hostname='0.0.0.0', port=2525)
            controller.start()
            print("[SMTP] Listening on 0.0.0.0:2525")
            loop.run_forever()
        except Exception as e:
            print(f"[SMTP] Error: {e}")

# ── GLOBAL STATE ──────────────────────────────────────────────────────────────

init_db()
ai = SpamShieldML()
smtp_receiver = SMTPReceiver(ai)
smtp_receiver.start()

def process_incoming_email(email_obj):
    row_id = db_save_email(email_obj)
    email_obj['id'] = row_id

    a = email_obj['analysis']
    db_increment('total')
    if a['is_spam']:
        db_increment('spam')
        db_increment('blocked')
        cat = a['category']
        if cat in ['phishing','advance_fee','financial_scam','health_spam',
                   'malware','romance_scam','lottery']:
            db_increment(cat)
    else:
        db_increment('legitimate')

    # Build serialisable email for socket
    payload = {
        'id': row_id,
        'sender': email_obj['sender'],
        'subject': email_obj['subject'],
        'body': email_obj['body'],
        'timestamp': email_obj['timestamp'],
        'is_spam': a['is_spam'],
        'spam_score': a['spam_score'],
        'confidence': a['confidence'],
        'category': a['category'],
        'threat_level': a['threat_level'],
        'verdict': a['verdict'],
        'red_flags': a['red_flags'],
        'layer_scores': a['layer_scores'],
        'attack_type': email_obj.get('attack_type','unknown'),
        'source': email_obj.get('source','simulator'),
        'is_read': False,
        'is_starred': False,
    }
    socketio.emit('new_email', payload)
    socketio.emit('stats_update', db_get_stats())
    return payload

# ── ROUTES ────────────────────────────────────────────────────────────────────

@app.route('/')
def inbox_page():
    return render_template('inbox.html')

@app.route('/shield')
def shield_page():
    return render_template('shield.html')

@app.route('/simulator')
def simulator_page():
    return render_template('simulator.html')

@app.route('/api/inbox')
def get_inbox():
    f = request.args.get('filter')
    t = request.args.get('threat')
    return jsonify(db_get_emails(filter_type=f, threat_level=t))

@app.route('/api/stats')
def get_stats():
    stats = db_get_stats()
    stats['ml_accuracy'] = round(ai.train_accuracy * 100, 1)
    return jsonify(stats)

@app.route('/api/analyze', methods=['POST'])
def analyze_email():
    return jsonify(ai.analyze(request.json))

@app.route('/api/send_email', methods=['POST'])
def receive_email():
    data = request.json
    analysis = ai.analyze(data)
    email_obj = {
        'sender': data.get('sender','unknown@domain.com'),
        'subject': data.get('subject','(no subject)'),
        'body': data.get('body',''),
        'timestamp': datetime.now().strftime('%Y-%m-%d %H:%M:%S'),
        'analysis': analysis,
        'attack_type': data.get('attack_type','legitimate'),
        'source': 'simulator',
    }
    payload = process_incoming_email(email_obj)
    return jsonify({'success': True, 'analysis': analysis, 'email': payload})

@app.route('/api/email/<int:email_id>/read', methods=['POST'])
def mark_read(email_id):
    db_mark_read(email_id)
    return jsonify({'success': True})

@app.route('/api/email/<int:email_id>/star', methods=['POST'])
def toggle_star(email_id):
    db_toggle_star(email_id)
    return jsonify({'success': True})

@app.route('/api/email/<int:email_id>', methods=['DELETE'])
def delete_email(email_id):
    db_delete_email(email_id)
    socketio.emit('email_deleted', {'id': email_id})
    return jsonify({'success': True})

@app.route('/api/clear_inbox', methods=['POST'])
def clear_inbox():
    db_clear_all()
    socketio.emit('inbox_cleared', {})
    socketio.emit('stats_update', db_get_stats())
    return jsonify({'success': True})

if __name__ == '__main__':
    print("\n" + "═"*58)
    print("  🛡️  SpamShield AI v2 — Production Mode")
    print("═"*58)
    print("  📬  Inbox:      http://localhost:5000")
    print("  🛡️  Shield:     http://localhost:5000/shield")
    print("  📡  Simulator:  http://localhost:5000/simulator")
    print("  📨  SMTP:       port 2525")
    print(f"  🧠  ML Model:   {ai.train_accuracy:.1%} accuracy")
    print("═"*58 + "\n")
    socketio.run(app, debug=False, port=5000, allow_unsafe_werkzeug=True)
