# Phishing Email Analyzer

**Live in your browser:** https://prashprash-do.github.io/Prashanth.githu.io/phishing/

Explains why an email looks like phishing: SPF/DKIM/DMARC results, reply-to mismatch, lookalike domains, disguised links, risky attachments and pressure language. Python standard library only.

    python analyzer.py sample_phish.eml
    python app.py      # http://localhost:8000
    python -m unittest

**Limits:** rule-based; it does not check live reputation lists, and it can miss well-written attacks.
