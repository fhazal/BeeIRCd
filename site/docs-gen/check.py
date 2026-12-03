"""Check every internal link and #anchor of the built docs."""
import os,re,sys,html,collections
root=os.path.abspath(os.path.join(os.path.dirname(__file__),"..")); docs=os.path.join(root,"docs")
pages={}
for d,_,fs in os.walk(docs):
    for f in fs:
        if f=="index.html":
            url="/"+os.path.relpath(d,root).replace("\\","/")+"/"
            pages[url]=open(os.path.join(d,f),encoding="utf-8").read()
home=os.path.join(root,"index.html")
homeids=set(re.findall(r'\sid="([^"]+)"',open(home,encoding="utf-8").read())) if os.path.exists(home) else set()
ids={u:set(re.findall(r'\sid="([^"]+)"',h)) for u,h in pages.items()}
bad=collections.Counter(); ext=set(); dup=[]
for u,h in pages.items():
    c=collections.Counter(re.findall(r'\sid="([^"]+)"',h))
    dup+=[(u,i) for i,n in c.items() if n>1]
    for href in re.findall(r'href="([^"]+)"',h):
        href=html.unescape(href)
        if href.startswith(("http","data:")) or href.startswith("/docs/docs."):
            if "github.com" in href and "/blob/main/docs/" in href: bad[(u,href)]+=1
            ext.add(href) ; continue
        if href=="/": continue
        if href.startswith("/#"):
            if href[2:] not in homeids: bad[(u,href)]+=1
            continue
        p,_,frag=href.partition("#")
        tgt=p or u
        if not frag and p.count("/")==1 and os.path.isfile(os.path.join(root,p[1:])): continue  # site-root file (favicon, logo)
        if tgt not in pages: bad[(u,href)]+=1; continue
        if frag and frag not in ids[tgt]: bad[(u,href)]+=1
for (u,h),n in sorted(bad.items()): print("BAD",u,"->",h)
for u,i in dup: print("DUP",u,i)
print(len(pages),"pages,",len(bad),"bad links,",len(dup),"duplicate ids")
for e in sorted(ext):
    if "github" in e and "edit" not in e and "releases/tag" not in e: print("EXT",e)
