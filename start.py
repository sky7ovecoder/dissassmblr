import subprocess
import os
import time

# Определяем пути
base_path = r"C:\Users\sky7o\Desktop\coding C\assembler+dissasembler"
frontend_path = os.path.join(base_path, "frontend")

def run_project():
    print("starting")

    print(f"opening server.py")
    subprocess.Popen(
        ["python", "server.py"],
        cwd=base_path,
        creationflags=subprocess.CREATE_NEW_CONSOLE
    )
    time.sleep(2)

    print(f"frontend starting{frontend_path}...")
    subprocess.Popen(
        "npm start",
        cwd=frontend_path,
        shell=True,
        creationflags=subprocess.CREATE_NEW_CONSOLE
    )

    print("\n vse ok brat")
    print("zakroi okno xolodno je")
    time.sleep(3)

if __name__ == "__main__":
    run_project()