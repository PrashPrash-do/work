# Log Triage Assistant

**Live in your browser:** https://prashprash-do.github.io/Prashanth.githu.io/logs/

Groups SSH login events by IP, labels them benign / suspicious / incident with simple rules, and can ask an LLM for a second opinion. `evaluate.py` measures how often each is wrong.

    python triage.py sample_auth.log
    python evaluate.py
    GEMINI_API_KEY=... python evaluate.py --llm

The 10 test cases are synthetic. Two are deliberately hard, to show where fixed rules fail. Do not send real logs to a free AI service.
