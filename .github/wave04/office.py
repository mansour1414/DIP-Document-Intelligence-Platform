import uno,sys,subprocess,time,os
from com.sun.star.beans import PropertyValue
from pathlib import Path
def prop(k,v):
    p=PropertyValue();p.Name=k;p.Value=v;return p
def url(n):
    return uno.systemPathToFileUrl(str(Path(n).resolve()))
pipe="pipe,name=dipoffline"
server=subprocess.Popen(["soffice","-env:UserInstallation=file:///tmp/lo-create","--headless","--nologo","--nodefault","--norestore","--accept="+pipe+";urp;StarOffice.ComponentContext"],stdout=subprocess.DEVNULL,stderr=subprocess.DEVNULL)
try:
    local=uno.getComponentContext()
    res=local.ServiceManager.createInstanceWithContext("com.sun.star.bridge.UnoUrlResolver",local)
    for _ in range(80):
        try: ctx=res.resolve("uno:"+pipe+";urp;StarOffice.ComponentContext");break
        except Exception:time.sleep(.25)
    desk=ctx.ServiceManager.createInstanceWithContext("com.sun.star.frame.Desktop",ctx)
    for kind,base,ext,title,fmt in [
        ("swriter","arabic","docx","تقرير اختبار اللغة العربية","Office Open XML Text"),
        ("swriter","english","docx","English sample report","Office Open XML Text"),
        ("scalc","table","xlsx","Table 6842","Calc Office Open XML"),
        ("simpress","slide","pptx","Slide 9375","Impress Office Open XML")]:
        doc=desk.loadComponentFromURL("private:factory/"+kind,"_blank",0,(prop("Hidden",True),))
        try:
            if kind=="swriter":
                cur=doc.Text.createTextCursor()
                cur.CharHeight=23.0
                if base=="arabic":
                    cur.CharFontNameComplex="Noto Naskh Arabic";cur.CharHeightComplex=28.0
                    cur.WritingMode=1
                    cur.ParaAdjust=uno.Enum("com.sun.star.style.ParagraphAdjust","RIGHT")
                doc.Text.insertString(cur,title,False)
            elif kind=="scalc":
                sh=doc.Sheets.getByIndex(0)
                sh.Columns.getByIndex(0).Width=6500
                sh.getCellRangeByName("A1").String=title
            else:
                page=doc.DrawPages.getByIndex(0)
                shp=doc.createInstance("com.sun.star.drawing.TextShape")
                sz=uno.createUnoStruct("com.sun.star.awt.Size");sz.Width=15000;sz.Height=3000
                pt=uno.createUnoStruct("com.sun.star.awt.Point");pt.X=1800;pt.Y=1800
                shp.setSize(sz);shp.setPosition(pt);page.add(shp);shp.String=title
            doc.storeAsURL(url(base+"."+ext),(prop("FilterName",fmt),prop("Overwrite",True)))
            print("generated",base,flush=True)
        except Exception as e: print("error",base,type(e).__name__,str(e)[:180],flush=True)
        finally:doc.close(True)
    desk.terminate()
finally:
    try: server.wait(timeout=8)
    except subprocess.TimeoutExpired: server.terminate()
