"""Discover published release candidates. Discovery is not download authorization."""
import json
from fnmatch import fnmatchcase
import re
from urllib.request import Request, urlopen
from .evidence import HEX, PROJECT, identifier, timestamp

REPO = re.compile(r"[A-Za-z0-9_.-]{1,100}/[A-Za-z0-9_.-]{1,100}\Z")


def parse_release(project, repository, asset_name, data):
    identifier(project, PROJECT, "project")
    identifier(repository, REPO, "GitHub repository")
    if any(part in (".","..") for part in repository.split("/")):
        raise ValueError("invalid GitHub repository")
    if not isinstance(asset_name,str) or not asset_name.endswith(".exe") or "/" in asset_name or "\\" in asset_name:
        raise ValueError("expected a .exe asset pattern without directory separators")
    if not isinstance(data,dict) or data.get("draft") is not False or data.get("prerelease") is not False:
        raise ValueError("expected a published, stable release")
    release_id=data.get("id")
    tag=data.get("tag_name")
    if type(release_id) is not int or release_id<1 or not isinstance(tag,str) or not 1<=len(tag)<=160:
        raise ValueError("invalid release metadata")
    assets=data.get("assets")
    if not isinstance(assets,list):
        raise ValueError("release asset list unavailable")
    matches=[a for a in assets if isinstance(a,dict) and isinstance(a.get("name"),str) and fnmatchcase(a["name"],asset_name)]
    if len(matches)!=1:
        raise ValueError("latest release does not contain exactly one matching installer")
    a=matches[0]
    size=a.get("size")
    asset_id=a.get("id")
    if type(size) is not int or size<=0 or type(asset_id) is not int or asset_id<1:
        raise ValueError("invalid asset metadata")
    digest=a.get("digest")
    sha=digest[7:] if isinstance(digest,str) and digest.startswith("sha256:") else None
    if sha is not None:
        identifier(sha,HEX,"asset digest")
    return {"project":project,"repository":repository,"release_id":release_id,
            "tag":tag,"asset_id":asset_id,"asset":a["name"],"bytes":size,"sha256":sha,
            "discovered_at":timestamp()}


def discover(project, repository, asset_name):
    identifier(repository, REPO, "GitHub repository")
    if any(part in (".","..") for part in repository.split("/")):
        raise ValueError("invalid GitHub repository")
    request=Request(f"https://api.github.com/repos/{repository}/releases/latest",
                    headers={"Accept":"application/vnd.github+json","User-Agent":"Release-Replay"})
    with urlopen(request,timeout=12) as response:
        if not response.geturl().startswith("https://api.github.com/"):
            raise ValueError("unexpected GitHub API redirect")
        data=response.read(2_000_001)
    if len(data)>2_000_000:
        raise ValueError("release metadata exceeds 2 MB")
    return parse_release(project,repository,asset_name,json.loads(data))
