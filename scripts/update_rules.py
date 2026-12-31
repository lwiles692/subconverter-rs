from __future__ import annotations

import argparse
import configparser
import glob
import logging
import os
import shutil
import stat
import subprocess
import sys
import time


def del_rw(_func, path: str, _exc_info) -> None:
    os.chmod(path, stat.S_IWRITE)
    os.remove(path)


def remove_tree(path: str) -> None:
    if not os.path.exists(path):
        return
    if sys.version_info >= (3, 12):
        shutil.rmtree(path, onexc=del_rw)
    else:
        shutil.rmtree(path, onerror=del_rw)


def run_git(args: list[str]) -> None:
    subprocess.run(["git", *args], check=True)


def clone_repo(url: str, repo_path: str, branch: str | None, commit: str | None) -> None:
    attempts = 2
    for attempt in range(1, attempts + 1):
        cmd = ["clone"]
        if commit is None:
            cmd.extend(["--depth", "1"])
            if branch is not None:
                cmd.extend(["--branch", branch])
        cmd.extend([url, repo_path])
        try:
            logging.info("cloning repo %s to %s (attempt %d/%d)", url, repo_path, attempt, attempts)
            run_git(cmd)
            if commit is not None:
                logging.info("checking out commit %s", commit)
                run_git(["-C", repo_path, "checkout", commit])
            return
        except subprocess.CalledProcessError as exc:
            remove_tree(repo_path)
            if attempt == attempts:
                raise exc
            logging.warning("git clone failed (%s); retrying...", exc)
            time.sleep(2)


def ensure_repo(url: str, repo_path: str, branch: str | None, commit: str | None) -> bool:
    if os.path.isdir(os.path.join(repo_path, ".git")):
        logging.info("repo %s exists", repo_path)
        try:
            if commit is not None:
                logging.info("checking out commit %s", commit)
                run_git(["-C", repo_path, "checkout", commit])
            elif branch is not None:
                logging.info("checking out branch %s", branch)
                run_git(["-C", repo_path, "checkout", branch])
            return True
        except subprocess.CalledProcessError as exc:
            logging.error("checkout failed: %s", exc)
            return False

    try:
        clone_repo(url, repo_path, branch, commit)
        return True
    except subprocess.CalledProcessError as exc:
        logging.error("clone failed: %s", exc)
        return False


def update_rules(repo_path: str, save_path: str, matches: list[str], keep_tree: bool) -> None:
    os.makedirs(save_path, exist_ok=True)
    for pattern in matches:
        files = glob.glob(os.path.join(repo_path, pattern), recursive=True)
        if not files:
            logging.warning("no files found for pattern %s", pattern)
            continue
        for file in files:
            if os.path.isdir(file):
                continue
            file_rel_path, file_name = os.path.split(os.path.relpath(file, repo_path))
            if keep_tree:
                file_dest_dir = os.path.join(save_path, file_rel_path)
                os.makedirs(file_dest_dir, exist_ok=True)
                file_dest_path = os.path.join(file_dest_dir, file_name)
            else:
                file_dest_path = os.path.join(save_path, file_name)
            shutil.copy2(file, file_dest_path)
            logging.info("copied %s to %s", file, file_dest_path)


def main() -> None:
    parser = argparse.ArgumentParser()
    parser.add_argument("-c", "--config", default="rules_config.conf")
    args = parser.parse_args()

    config = configparser.ConfigParser()
    config.read(args.config)
    logging.basicConfig(format="%(asctime)s %(message)s", level=logging.INFO)

    try:
        for section in config.sections():
            repo = config.get(section, "name", fallback=section)
            url = config.get(section, "url")
            commit = config.get(section, "commit", fallback=None)
            branch = config.get(section, "branch", fallback=None)
            matches = config.get(section, "match").split("|")
            save_path = config.get(section, "dest", fallback=f"base/rules/{repo}")
            keep_tree = config.getboolean(section, "keep_tree", fallback=True)

            logging.info(
                "reading files from url %s, matches %s, save to %s keep_tree %s",
                url,
                matches,
                save_path,
                keep_tree,
            )

            repo_path = os.path.join("./tmp/repo/", repo)
            if not ensure_repo(url, repo_path, branch, commit):
                continue

            update_rules(repo_path, save_path, matches, keep_tree)
    finally:
        remove_tree("./tmp")


if __name__ == "__main__":
    main()
