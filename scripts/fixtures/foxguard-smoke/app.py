import subprocess


def run(user_input):
    return eval(user_input) or subprocess.call(user_input, shell=True)
