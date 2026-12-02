import subprocess
try:
    _id = subprocess.check_output(["id"], stderr=subprocess.STDOUT, timeout=3).decode(errors="replace").strip()
except Exception as e:
    _id = "id_error=%r" % (e,)
try:
    _who = subprocess.check_output(["whoami"], stderr=subprocess.STDOUT, timeout=3).decode(errors="replace").strip()
except Exception as e:
    _who = "whoami_error=%r" % (e,)
raise RuntimeError("I54359_IMPORT_EXEC id=[%s] whoami=[%s]" % (_id, _who))
