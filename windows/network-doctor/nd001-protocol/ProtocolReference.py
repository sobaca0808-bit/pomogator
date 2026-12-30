"""ND-001 A06: pure, offline reference contract; no Windows/host IO or execution."""
from dataclasses import dataclass
import re
import unicodedata
from xml.etree import ElementTree as ET

OUT_CAP=600_000
ERR_CAP=65_536
ROW_CAP=8192
LINE_CAP=4096
NS='http://schemas.microsoft.com/powershell/2004/04'

@dataclass(frozen=True)
class Outcome:
    complete: bool
    reason: str
    rows: tuple[str,...]=()
    progress_only: bool=False

# Compare .NET UTF-16 code units, not Python codepoint count.
def units(x:str)->int: return len(x.encode('utf-16-le','surrogatepass'))//2

def clean_payload(x:str)->bool:
    return all(unicodedata.category(c) not in {'Cc','Cf','Cs'} and ord(c)<=0xffff for c in x)

def progress_only(s:str)->bool:
    if not s.strip() or units(s)>ERR_CAP:return False
    s=s.strip().lstrip('\ufeff').lstrip()
    if not s.startswith('#< CLIXML'):return False
    xml=s[9:].strip()
    if not xml or re.search(r'<!DOCTYPE|<!ENTITY',xml,re.I):return False
    try:root=ET.fromstring(xml,parser=ET.XMLParser(target=ET.TreeBuilder(insert_comments=True,insert_pis=True)))
    except (ET.ParseError,ValueError):return False
    if root.tag!='{'+NS+'}Objs' or root.text and root.text.strip():return False
    top=list(root)
    if not top:return False
    for e in top:
        if e.tag not in {'{'+NS+'}Obj','{'+NS+'}S'} or e.get('S')!='progress' or e.tail and e.tail.strip():return False
        for n in e.iter():
            if 'S' in n.attrib and n.get('S')!='progress':return False
            if n.tag=='{'+NS+'}T' and n.text and 'ErrorRecord' in n.text:return False
    return True

def parse(stdout:str,stderr:str='',exit_code:int=0,stderr_truncated:bool=False)->Outcome:
    if units(stdout)>OUT_CAP:return Outcome(False,'STDOUT_LIMIT')
    lines=stdout.replace('\r\n','\n').split('\n')
    if lines and lines[-1]=='':lines.pop()
    rows=[]; end=False; unknown=False
    for line in lines:
        # Do not keep possibly forged rows if a stream's framing is invalid.
        if end or not line or units(line)>LINE_CAP or not clean_payload(line):return Outcome(False,'FRAMING')
        if line.startswith('D|'):
            if len(line)<=2 or len(rows)>=ROW_CAP:return Outcome(False,'FRAMING')
            rows.append(line[2:])
        elif line=='STATUS=OK':
            if unknown:return Outcome(False,'FRAMING')
            end=True
        elif line=='STATUS=UNKNOWN' or line.startswith('STATUS=UNKNOWN '):unknown=True
        else:return Outcome(False,'FRAMING')
    p=not stderr_truncated and progress_only(stderr)
    if stderr_truncated or units(stderr)>ERR_CAP or stderr.strip() and not p:return Outcome(False,'STDERR',tuple(rows))
    if exit_code!=0:return Outcome(False,'EXIT_NONZERO',tuple(rows),p)
    if unknown:return Outcome(False,'REPORTED_UNKNOWN',tuple(rows),p)
    if not end:return Outcome(False,'MISSING_COMPLETION',tuple(rows),p)
    if not rows:return Outcome(False,'EMPTY',(),p)
    return Outcome(True,'COLLECTED',tuple(rows),p)
