@echo off
if not exist "C:\Users\Mike\munder-difflin\logs" mkdir "C:\Users\Mike\munder-difflin\logs"
echo [%date% %time%] Starting Obsidian Exporter... >> "C:\Users\Mike\munder-difflin\logs\obsidian_exporter.log"
"C:\Users\Mike\google-mcp\.venv\Scripts\python.exe" "C:\Users\Mike\munder-difflin\scripts\obsidian_exporter.py" --vault-dir "C:\Users\Mike\viking-vault" >> "C:\Users\Mike\munder-difflin\logs\obsidian_exporter.log" 2>&1
