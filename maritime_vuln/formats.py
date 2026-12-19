"""Input adapters. Implementation sources are inventoried without executing them."""
import ast
import json
import re
from functools import reduce
from operator import xor
from pathlib import Path
import yaml
from jsonschema import Draft4Validator


def read(p):
    return Path(p).read_text(encoding="utf-8-sig")


def document(p):
    return json.loads(read(p)) if p.suffix.lower()==".json" else yaml.safe_load(read(p))


def inventory(path):
    text=read(path)
    if path.suffix.lower()==".py":
        tree=ast.parse(text)
        symbols={n.name:n.lineno for n in tree.body if isinstance(n,(ast.ClassDef,ast.FunctionDef,ast.AsyncFunctionDef))}
        deps=[n.module for n in ast.walk(tree) if isinstance(n,ast.ImportFrom) and n.level]
    elif path.suffix.lower()==".js":
        symbols={m[1]:text.count("\n",0,m.start())+1 for m in re.finditer(r"function\s+(\w+)\s*\(",text)}
        deps=sorted(set(re.findall(r"""require\(['"]([.][^'"]+)['"]\)""",text)))
    else:
        raise ValueError("Expected Python or JS source")
    return dict(mode="static inventory only",symbols=symbols,relative_imports=deps)


def records(path):
    text=read(path)
    if text.lstrip().startswith("["):
        for i,obj in enumerate(json.loads(text),1):
            yield i,json.dumps(obj,separators=(",",":"),ensure_ascii=False)
    else:
        for i,line in enumerate(text.splitlines(),1):
            if line.strip():
                yield i,line.strip()


CAN = re.compile(r'(?:(?:\([0-9.]+\)\s+)?\w+\s+)?([0-9A-Fa-f]{8})#([0-9A-Fa-f]*)')
CSV = re.compile(r'[^,]+,\d+,\d+,\d+,\d+,\d+(?:,.*)?')


def identify(line):
    if line.startswith("{"):
        return "signalk",line
    m=re.fullmatch(r'(?:\S+\s+)?([!$].*)',line)
    if m:
        return "nmea0183",m[1]
    if CAN.fullmatch(line) or CSV.fullmatch(line):
        return "nmea2000",line
    return "unknown",line


def sentence(line,s):
    body,sep,check=line[1:].partition("*")
    errors=[]
    if len(line)+2>s["sentence_structure"]["max_length_chars"]:
        errors.append("length")
    if not body.isascii():
        return ["non_ascii"],"unknown",False
    if sep:
        if check!=format(reduce(xor,body.encode(),0),"02X"):
            errors.append("checksum")
    elif s["checksum"]["required"]:
        errors.append("checksum_missing")
    tag,*fields=body.split(",")
    fmt=tag if tag.startswith("P") else tag[2:]
    meta=s["sentences"].get(fmt)
    if not meta or "repeating_group" in meta:
        return errors,fmt,False
    for key,f in meta.get("fields",{}).items():
        i=f.get("position")
        if not isinstance(i,int) or i<1:
            continue
        v=fields[i-1] if i<=len(fields) else ""
        if not v:
            if f.get("null_allowed") is False:
                errors.append(key+".required")
            continue
        if "constant" in f and str(f["constant"])!=v:
            errors.append(key+".constant")
        allowed=f.get("allowed_values")
        if isinstance(allowed,(dict,list)) and allowed and v not in map(str,allowed):
            errors.append(key+".enum")
        if isinstance(f.get("length"),int) and len(v)!=f["length"]:
            errors.append(key+".length")
    return errors,fmt,True


def frame(line,s):
    m=CAN.fullmatch(line)
    errors=[]
    if m:
        if int(m[1],16)>=2**s["frame_structure"]["identifier_bits"]:
            errors.append("identifier_width")
        if len(m[2])%2 or len(m[2])//2>s["frame_structure"]["payload_bytes"]["max"]:
            errors.append("payload_size")
        return errors,"CAN",True
    ts,priority,pgn,src,dst,n,*data=line.split(",")
    if len(data)!=int(n) or any(not re.fullmatch("[0-9A-Fa-f]{2}",v) for v in data):
        errors.append("data_bytes")
    if int(priority)>7 or max(int(src),int(dst))>255:
        errors.append("header_range")
    return errors,"PGN "+pgn,True


def validator(protocol,s):
    if protocol=="signalk":
        if "updates" not in s["properties"]:
            raise ValueError("Expected Delta schema")
        def local(x):
            if isinstance(x,dict):
                if "$ref" in x:
                    if not x["$ref"].startswith("#/"):
                        raise ValueError("Use a merged schema with local references")
                    target=s
                    for k in x["$ref"][2:].split("/"):
                        target=target[k.replace("~1","/").replace("~0","~")]
                for v in x.values():
                    local(v)
            elif isinstance(x,list):
                for v in x:
                    local(v)
        local(s)
        Draft4Validator.check_schema(s)
        v=Draft4Validator(s)
        def delta(line):
            try:
                obj=json.loads(line)
            except ValueError:
                return ["invalid_json"],"Delta",True
            issues=[e.json_path+" "+str(e.validator)+" "+e.message[:110] for e in v.iter_errors(obj)]
            return issues,"Delta",True
        return delta
    if protocol=="nmea0183":
        if not s.get("sentences"):
            raise ValueError("Missing sentences section")
        return lambda line:sentence(line,s)
    if not s.get("frame_structure"):
        raise ValueError("Missing frame structure")
    return lambda line:frame(line,s)
