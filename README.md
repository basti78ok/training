# Training

Persönliche Trainings-App für Laufen und Rennrad, als Web-App fürs Handy.

- Die Trainingsdaten in `data.enc.json` sind verschlüsselt (AES-GCM, Schlüssel per RSA-OAEP, privater Schlüssel per Passwort geschützt). Ohne Passwort sind sie nicht lesbar.
- `.github/workflows/update.yml` läuft dreimal täglich und auf Knopfdruck: holt Werte über die offizielle Garmin Connect Personal API, lässt Claude auswerten und speichert verschlüsselt (`tools/cloud-update.mjs`).
- Benötigte Repository-Secrets: `GARMIN_API_KEY`, `ANTHROPIC_API_KEY`, `TRAINING_KEY`.
- Die Wunsch-Prüfung ruft die Claude API mit einem API-Schlüssel auf, der nur auf dem Handy gespeichert ist.
