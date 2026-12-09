
"""Sandbox helpers. All simulators are confined to a folder holding a marker file."""

import os
import random
import shutil
import stat
import time

MARKER = ".SANDBOX_OK"

WORDS = (
    "report budget meeting invoice project data user log config note backup "
    "security network system alpha beta gamma delta server client"
).split()


def _remove_readonly(func, path, exc_info):
    """Handle Windows read-only files during sandbox cleanup."""
    try:
        os.chmod(path, stat.S_IWRITE)
        func(path)
    except FileNotFoundError:
        pass


def _remove_existing_sandbox(path, retries=8):
    """Remove an existing sandbox, including read-only files."""
    if not os.path.exists(path):
        return

    last_error = None

    for attempt in range(retries):
        try:
            shutil.rmtree(path, onerror=_remove_readonly)
            return
        except FileNotFoundError:
            return
        except OSError as exc:
            last_error = exc
            if attempt < retries - 1:
                time.sleep(0.5)

    raise PermissionError(
        f"Could not remove existing sandbox: {path}. "
        f"Last error: {last_error}"
    )


def make_sandbox(path, n_files=120, subdirs=4):
    """
    Create a fresh sandbox containing dummy documents.

    WARNING:
    The existing directory at 'path' is deleted and recreated.
    Only use a dedicated sandbox directory.
    """

    if n_files < 0 or subdirs < 0:
        raise ValueError("n_files and subdirs cannot be negative.")

    path = os.path.abspath(path)

    # Refuse dangerous or ambiguous paths.
    if os.path.exists(path) and not os.path.isdir(path):
        raise NotADirectoryError(f"Sandbox path is not a directory: {path}")

    # Remove the previous sandbox completely.
    _remove_existing_sandbox(path)

    # Create a new sandbox.
    os.makedirs(path, exist_ok=False)

    # Create the safety marker.
    marker_path = os.path.join(path, MARKER)

    with open(marker_path, "w", encoding="utf-8") as marker:
        marker.write("safe to modify\n")

    # Create subdirectories.
    dirs = [path]

    for i in range(subdirs):
        folder = os.path.join(path, f"folder{i}")
        os.makedirs(folder, exist_ok=True)
        dirs.append(folder)

    # Generate harmless dummy documents.
    extensions = [".txt", ".csv", ".log", ".md", ".docx"]

    for i in range(n_files):
        directory = random.choice(dirs)
        extension = random.choice(extensions)

        filename = f"file{i}{extension}"
        filepath = os.path.join(directory, filename)

        content = " ".join(
            random.choices(
                WORDS,
                k=random.randint(300, 1500)
            )
        )

        with open(filepath, "w", encoding="utf-8") as file:
            file.write(content)

    return path


def assert_sandbox(path):
    """
    Refuse to operate outside a directory containing the safety marker.
    """
    path = os.path.abspath(path)
    marker_path = os.path.join(path, MARKER)

    if not os.path.isdir(path):
        raise SystemExit(
            f"Refusing to run: {path} is not a valid directory."
        )

    if not os.path.isfile(marker_path):
        raise SystemExit(
            f"Refusing to run: {path} is not a sandbox "
            f"(missing {MARKER})."
        )


def list_files(path):
    """Return all sandbox files except the safety marker."""
    assert_sandbox(path)

    out = []

    for root, _, files in os.walk(path):
        for filename in files:
            if filename != MARKER:
                out.append(os.path.join(root, filename))

    return out
