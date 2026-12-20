import sys
sys.dont_write_bytecode = True
from lanceur import main

try:
    main()
except Exception:
    from tkinter import messagebox
    messagebox.showerror("Trace","Impossible de démarrer Trace. Vérifie que Docker Desktop est démarré puis rouvre Trace.")
