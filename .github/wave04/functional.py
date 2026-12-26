import os,sys,subprocess,json,unicodedata,re,hashlib,importlib,importlib.metadata as md
from pathlib import Path
def run(*a):
    p=subprocess.run(a,capture_output=True,timeout=100)
    if p.returncode: raise ValueError(str(a[0])+" "+str(p.returncode)+" "+p.stderr.decode(errors="replace")[:160])
    return p.stdout.decode(errors="replace").strip()
def norm(s):
    return re.sub(r'[\s\u200e\u200f\u202a-\u202e\u0640]', '',unicodedata.normalize('NFKC',s))
results={}
def step(k,fn):
    try:results[k]={"status":"PASS","proof":fn()}
    except Exception as e:results[k]={"status":"FAIL","reason":type(e).__name__+" "+str(e)[:190]}
    print(k,results[k],flush=True)
    Path('/out/tests.json').write_text(json.dumps(results,ensure_ascii=False,indent=1))
def environment():
    assert sys.version_info[:2]==(3,13) and os.getuid()==1001
    assert os.listdir('/sys/class/net')==['lo']
    assert run("getconf","GNU_LIBC_VERSION").startswith('glibc 2.41')
    assert not any(Path(p,'npm').exists()for p in os.getenv('PATH').split(':'))
    return sys.version
step("python",environment)
step("pip-check",lambda:run(sys.executable,"-m","pip","check"))
mods={"pillow":"PIL.Image","fonttools":"fontTools.ttLib","pydantic-core":"pydantic_core._pydantic_core","lxml":"lxml.etree","markdown-it-py":"markdown_it","pdfminer-six":"pdfminer.high_level","fpdf2":"fpdf","rich":"rich","cffi":"_cffi_backend","cryptography":"cryptography.hazmat.bindings._rust","charset-normalizer":"charset_normalizer","pypdfium2":"pypdfium2","pi-heif":"pi_heif"}
def checkdist(n,v):
    assert md.version(n)==v
    mod=mods.get(n,n.replace('-','_'))
    run(sys.executable,"-c","import "+mod)
    return v
for l in Path('/probes/requirements.txt').read_text().splitlines():
    n,v=l.split()[0].split('==')
    step('import-'+n,lambda:checkdist(n,v))
def engines():
    import pikepdf
    libpaths=sorted(set(s.split()[-1] for s in Path('/proc/self/maps').read_text().splitlines()if 'libqpdf'in s))
    assert len(libpaths)==1 and 'pikepdf.libs/'in libpaths[0]
    assert pikepdf.__libqpdf_version__=='12.4.4'
    return [pikepdf.__libqpdf_version__,libpaths,run("qpdf","--version").splitlines()[0]]
step('loader',engines)
step('ocrmypdf-cli',lambda:run('ocrmypdf','--version'))
step('datasets',lambda:run('tesseract','--list-langs'))
def checkocr(lang,phrase):
    run('pango-view','--no-display','--margin=50','--dpi=180','--font='+('Noto Naskh Arabic 32' if lang=='ara' else 'DejaVu Sans 32'),'--text='+phrase,'--output='+lang+'.png')
    out=run('tesseract',lang+'.png','stdout','--psm','7','-l',lang)
    Path('/out/'+lang+'.txt').write_text(out)
    assert norm(out)==norm(phrase),out
    return out
step("ara",lambda:checkocr('ara','اللغة العربية'))
step("eng",lambda:checkocr('eng','English report'))
def combined():
    from PIL import Image
    a=Image.open('ara.png').convert('RGB');b=Image.open('eng.png').convert('RGB')
    mix=Image.new('RGB',(max(a.width,b.width)+100,a.height+b.height+100),'white')
    mix.paste(a,(50,30));mix.paste(b,(50,a.height+40))
    mix.save("dual.png",dpi=(300,300))
    s=run('tesseract','dual.png','stdout','-l','ara+eng','--psm','6')
    Path('/out/dual.txt').write_text(s)
    assert norm('اللغة العربية') in norm(s) and 'Englishreport'in norm(s),s
    return s
step('ara+eng',combined)
def ocrpipe():
    run('ocrmypdf','--jobs','1','--output-type','pdf','--optimize','0','--image-dpi','300','-l','ara+eng','dual.png','ocr.pdf')
    run('qpdf','--check','ocr.pdf')
    s=run('pdftotext','ocr.pdf','-')
    Path('/out/ocr.txt').write_text(s)
    assert 'Englishreport' in norm(s) and norm('اللغة العربية')in norm(s),s
    return s
step('ocr-pdf',ocrpipe)
step("uno-generation",lambda:run('/usr/bin/python3','/probes/office.py'))
def convert(name,ext,title):
    import pikepdf
    from PIL import Image
    run("soffice","-env:UserInstallation=file:///tmp/lo-"+name,"--headless","--convert-to","pdf",name+"."+ext)
    pdf=name+'.pdf'
    run('qpdf','--check',pdf)
    with pikepdf.open(pdf) as p: assert len(p.pages)==1
    run('pdftoppm','-singlefile','-r','100','-png',pdf,name)
    im=Image.open(name+'.png').convert('L')
    box=im.point(lambda a:255 if a<160 else 0).getbbox()
    assert box and box[2]-box[0]>20
    s=run('pdftotext','-layout',pdf,'-')
    fonts=run('pdffonts',pdf)
    meta=dict(text=s,box=box,size=im.size,fonts=fonts,sha=hashlib.sha256(Path(pdf).read_bytes()).hexdigest())
    Path('/out/'+name+'.json').write_text(json.dumps(meta,ensure_ascii=False))
    assert norm(title)in norm(s),s
    if name=='arabic':
        assert 'Noto'in fonts and (box[0]+box[2])>im.width
    return meta['box']
for n,e,t in [('arabic','docx','تقرير اختبار اللغة العربية'),('english','docx','English sample report'),('table','xlsx','Table 6842'),('slide','pptx','Slide 9375')]:
    step(n,lambda:convert(n,e,t))
if any(v["status"]!="PASS"for v in results.values()):sys.exit(1)
