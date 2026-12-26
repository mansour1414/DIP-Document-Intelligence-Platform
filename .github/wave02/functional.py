import os, pathlib, re, secrets, subprocess, sys, unicodedata
from tempfile import TemporaryDirectory
q=sys.argv[1]
def cmd(*args):
    p=subprocess.run(args, stdout=subprocess.PIPE,stderr=subprocess.PIPE,timeout=30)
    if p.returncode:
        raise RuntimeError(f"failed command {args[0]} with status {p.returncode}")
    return p.stdout.decode("utf-8")
def check(file,count):
    cmd(q,"--check",file)
    assert int(cmd(q,"--show-npages",file))==count
def extract(file):
    return unicodedata.normalize("NFKC",cmd("pdftotext","-raw",file,"-"))
with TemporaryDirectory() as tmp:
    os.chdir(tmp)
    for lang,title in (("ar","تقرير الاعتماد العربي"),("en","DIP English report")):
        path=lang+".pdf"
        cmd("pango-view","--no-display","--font=DejaVu Sans 15","--text="+title,"--output="+path)
        check(path,1)
        s=extract(path)
        if lang=="ar":
            assert len(re.findall("[\u0621-\u064a]",s))>=10
        else:
            assert title in s
        print("fixture",lang,"valid")
    cmd(q,"--empty","--pages","ar.pdf","1","en.pdf","1","--","pair.pdf")
    check("pair.pdf",2)
    cmd(q,"pair.pdf","--pages",".","2,1","--","reverse.pdf")
    check("reverse.pdf",2)
    cmd(q,"reverse.pdf","--split-pages","split-%d.pdf")
    for n,lang in [(1,"en"),(2,"ar")]:
        f=f"split-{n}.pdf"
        check(f,1)
        assert extract(f)==extract(lang+".pdf")
    print("merge select split and text conservation passed")
    os.umask(0o077)
    pw=secrets.token_hex(18)
    pathlib.Path("args").write_text("\n".join(["pair.pdf","--encrypt",pw,secrets.token_hex(24),"256","--","locked.pdf"])+"\n")
    pathlib.Path("pw").write_text(pw+"\n")
    cmd(q,"@args")
    assert subprocess.run([q,"--check","locked.pdf"],capture_output=True,timeout=20).returncode==2
    assert "AESv3" in cmd(q,"--password-file=pw","--show-encryption","locked.pdf")
    cmd(q,"--password-file=pw","--decrypt","locked.pdf","roundtrip.pdf")
    check("roundtrip.pdf",2)
    assert extract("pair.pdf")==extract("roundtrip.pdf")
    print("AES-256 encryption password rejection decryption structure and text passed")
