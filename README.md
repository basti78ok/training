# Training

Persönliche Trainings-App für Laufen und Rennrad, als Web-App fürs Handy.

- Die Trainingsdaten in `data.enc.json` sind mit AES-GCM verschlüsselt (Schlüssel per PBKDF2 aus einem Passwort). Ohne Passwort sind sie nicht lesbar.
- Die Datei wird dreimal täglich automatisch aktualisiert (`tools/update.mjs`).
- Die Wunsch-Prüfung ruft die Claude API mit einem API-Schlüssel auf, der nur auf dem Handy gespeichert ist.
