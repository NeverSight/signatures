#!/usr/bin/env python3
"""Build MSVC user libraries from pinned sources and link mapped probes.

Run from a Visual Studio developer prompt for the target architecture:

    python scripts/build_user_library_probes.py x64 --output out --work work

Training builds leave `<name>.lib` beside `<name>-<arch>-probe.{exe,map}`.
Builds named `held*` are evaluation only and leave just the probe.
"""

from __future__ import annotations

import argparse
import hashlib
import shutil
import subprocess
import sys
import tarfile
import urllib.request
import zipfile
from pathlib import Path

PROBES = Path(__file__).resolve().parents[1] / "validation" / "user-library"

SOURCES = {
    "lua-5.0.3": ("https://www.lua.org/ftp/lua-5.0.3.tar.gz",
                  "1193a61b0e08acaa6eee0eecf29709179ee49c71baebc59b682a25c3b5a45671"),
    "lua-5.4.7": ("https://www.lua.org/ftp/lua-5.4.7.tar.gz",
                  "9fbf5e28ef86c69858f6d3d34eccc32e911c1a28b4120ff3e84aaa70cfbf1e30"),
    "protobuf-3.21.12": ("https://github.com/protocolbuffers/protobuf/releases/download/v21.12/protobuf-cpp-3.21.12.tar.gz",
                         "4eab9b524aa5913c6fffb20b2a8abf5ef7f95a80bc0701f3a6dbb4c607f73460"),
    "curl-7.65.1": ("https://curl.se/download/curl-7.65.1.tar.gz",
                  "821aeb78421375f70e55381c9ad2474bf279fc454b791b7e95fc83562951c690"),
    "curl-7.65.3": ("https://curl.se/download/curl-7.65.3.tar.gz",
                  "4376ac72b95572fb6c4fbffefb97c7ea0dd083e1974c0e44cd7e49396f454839"),
    "curl-7.88.0": ("https://curl.se/download/curl-7.88.0.tar.gz",
                  "dfb8582a05a893e305783047d791ffef5e167d295cf8d12b9eb9cfa0991ca5a9"),
    "curl-7.88.1": ("https://curl.se/download/curl-7.88.1.tar.gz",
                  "cdb38b72e36bc5d33d5b8810f8018ece1baa29a8f215b4495e495ded82bbf3c7"),
    "lua-5.0.2": ("https://www.lua.org/ftp/lua-5.0.2.tar.gz",
                  "a6c85d85f912e1c321723084389d63dee7660b81b8292452b190ea7190dd73bc"),
    "lua-5.1.4": ("https://www.lua.org/ftp/lua-5.1.4.tar.gz",
                  "b038e225eaf2a5b57c9bcc35cd13aa8c6c8288ef493d52970c9545074098af3a"),
    "lua-5.1.5": ("https://www.lua.org/ftp/lua-5.1.5.tar.gz",
                  "2640fc56a795f29d28ef15e13c34a47e223960b0240e8cb0a82d9b0738695333"),
    "lua-5.3.5": ("https://www.lua.org/ftp/lua-5.3.5.tar.gz",
                  "0c2eed3f960446e1a3e4b9a1ca2f3ff893b6ce41942cf54d5dd59ab4b3b058ac"),
    "lua-5.3.6": ("https://www.lua.org/ftp/lua-5.3.6.tar.gz",
                  "fc5fd69bb8736323f026672b1b7235da613d7177e72558893a0bdcd320466d60"),
    "lua-5.4.4": ("https://www.lua.org/ftp/lua-5.4.4.tar.gz",
                  "164c7849653b80ae67bec4b7473b884bf5cc8d2dca05653475ec2ed27b9ebf61"),
    "protobuf-3.21.9": ("https://github.com/protocolbuffers/protobuf/releases/download/v21.9/protobuf-cpp-3.21.9.tar.gz",
                  "bddc5dd16da45c89a510704683e02ba08c30af78fe092d255cf25b9b01259405"),
}

CMAKE = ["cmake", "-DCMAKE_POLICY_VERSION_MINIMUM=3.5", "-DCMAKE_BUILD_TYPE=Release",
         "-G", "Ninja", "-DCMAKE_POLICY_DEFAULT_CMP0091=NEW",
         "-DCMAKE_MSVC_RUNTIME_LIBRARY=MultiThreaded",
         "-DCMAKE_C_FLAGS_RELEASE=/O2 /DNDEBUG", "-DCMAKE_CXX_FLAGS_RELEASE=/O2 /DNDEBUG"]
CURL_OPTIONS = ["-DBUILD_SHARED_LIBS=OFF", "-DBUILD_CURL_EXE=OFF", "-DBUILD_TESTING=OFF",
                "-DENABLE_MANUAL=OFF", "-DCMAKE_USE_WINSSL=ON", "-DCMAKE_USE_SCHANNEL=ON",
                "-DCMAKE_USE_OPENSSL=OFF", "-DCURL_WINDOWS_SSPI=ON", "-DCURL_STATIC_CRT=ON",
                "-DCURL_ZLIB=OFF", "-DCURL_BROTLI=OFF", "-DCURL_ZSTD=OFF", "-DUSE_NGHTTP2=OFF",
                "-DCURL_USE_LIBPSL=OFF", "-DCMAKE_USE_LIBSSH2=OFF", "-DCURL_USE_LIBSSH2=OFF"]
CURL_LIBS = ["ws2_32.lib", "wldap32.lib", "crypt32.lib", "normaliz.lib", "advapi32.lib",
             "bcrypt.lib", "secur32.lib", "iphlpapi.lib"]
BOOST_PARTS = ("filesystem", "program_options", "regex", "date_time", "system")

# name, kind, version, optimization
TRAINING = [
    ("lua50o1", "lua", "5.0.3", "/O1"),
    ("lua54o1", "lua", "5.4.7", "/O1"),
    ("lua51", "lua", "5.1.5", "/O2"),
    ("lua53", "lua", "5.3.6", "/O2"),
    ("curl765", "curl", "7.65.1", "/O2"),
    ("curl788", "curl", "7.88.1", "/O2"),
    ("pb321", "protobuf", "3.21.12", "/O2"),
]
HELD_OUT = [
    ("heldlua50o1", "lua", "5.0.2", "/O1"),
    ("heldlua54o1", "lua", "5.4.4", "/O1"),
    ("heldlua51", "lua", "5.1.4", "/O2"),
    ("heldlua53", "lua", "5.3.5", "/O2"),
    ("heldcurl765", "curl", "7.65.3", "/O2"),
    ("heldcurl788", "curl", "7.88.0", "/O2"),
    ("heldpb321", "protobuf", "3.21.9", "/O2"),
]


def run(*cmd):
    print("+", " ".join(map(str, cmd)), flush=True)
    subprocess.run([str(c) for c in cmd], check=True, timeout=1500)


def fetch(url: str, dest: Path) -> Path:
    if not dest.exists():
        request = urllib.request.Request(url, headers={"User-Agent": "neverd-signatures"})
        partial = dest.with_name(dest.name + ".part")
        with urllib.request.urlopen(request, timeout=600) as response, partial.open("wb") as out:
            shutil.copyfileobj(response, out)
        partial.replace(dest)
    return dest


class Builder:
    def __init__(self, arch: str, out: Path, work: Path):
        self.arch, self.out, self.work = arch, out / arch, work
        self.out.mkdir(parents=True, exist_ok=True)
        work.mkdir(parents=True, exist_ok=True)

    def source(self, name: str) -> Path:
        url, sha = SOURCES[name]
        archive = fetch(url, self.work / url.rsplit("/", 1)[1])
        if hashlib.sha256(archive.read_bytes()).hexdigest() != sha:
            raise RuntimeError(f"hash mismatch for {url}")
        root = self.work / name
        if not root.exists():
            with tarfile.open(archive) as tar:
                tar.extractall(self.work, filter="data")
        return root

    def nuget(self, package: str, version: str) -> Path:
        dest = self.work / f"{package}.{version}"
        archive = fetch(f"https://www.nuget.org/api/v2/package/{package}/{version}",
                        self.work / f"{package}.{version}.nupkg")
        with zipfile.ZipFile(archive) as z:
            z.extractall(dest)
        return dest

    def probe(self, name, src, includes, libs, flags=(), link=()):
        stem = self.out / f"{name}-{self.arch}-probe"
        run("cl", "/nologo", "/O2", "/DNDEBUG", "/MT", f"/Fe:{stem}.exe",
            f"/Fo:{self.work / name}.obj", *flags, PROBES / src,
            *[f"/I{i}" for i in includes], "/link", f"/MAP:{stem}.map", *link, *libs)

    def place(self, lib: Path, name: str) -> Path:
        if name.startswith("held"):
            return lib
        dest = self.out / f"{name}.lib"
        shutil.copy(lib, dest)
        return dest

    def lua(self, name, version, opt):
        root = self.source(f"lua-{version}")
        obj = self.work / f"obj-{name}"
        obj.mkdir(exist_ok=True)
        if version.startswith("5.0"):
            includes = [root / "include", root / "src"]
            files = [p for p in (root / "src").glob("*.c") if p.name != "ltests.c"]
            files += list((root / "src" / "lib").glob("*.c"))
            src = "lua50_probe.c"
        else:
            includes = [root / "src"]
            files = [p for p in (root / "src").glob("*.c")
                     if p.name not in ("lua.c", "luac.c", "print.c")]
            src = "lua_probe.c"
        run("cl", "/nologo", "/c", "/MP", opt, "/MT", "/DNDEBUG", "/D_CRT_SECURE_NO_WARNINGS",
            *[f"/I{i}" for i in includes], f"/Fo{obj}/", *sorted(files))
        lib = obj / f"{name}.lib"
        run("lib", "/nologo", f"/OUT:{lib}", *sorted(obj.glob("*.obj")))
        lib = self.place(lib, name)
        self.probe(name, src, includes, [lib], link=[f"/WHOLEARCHIVE:{lib}"])

    def curl(self, name, version, opt):
        root = self.source(f"curl-{version}")
        build = self.work / f"b-{name}"
        run(*CMAKE, "-S", root, "-B", build, *CURL_OPTIONS)
        run("cmake", "--build", build)
        lib = self.place(next((build / "lib").glob("libcurl*.lib")), name)
        self.probe(name, "curl_probe.c", [root / "include"], [lib, *CURL_LIBS],
                   flags=["/DCURL_STATICLIB"])

    def protobuf(self, name, version, opt):
        root = self.source(f"protobuf-{version}")
        build = self.work / f"b-{name}"
        run(*CMAKE, "-S", root, "-B", build, "-Dprotobuf_BUILD_TESTS=OFF",
            "-Dprotobuf_BUILD_PROTOC_BINARIES=OFF", "-Dprotobuf_BUILD_LIBPROTOC=OFF",
            "-Dprotobuf_BUILD_SHARED_LIBS=OFF", "-Dprotobuf_MSVC_STATIC_RUNTIME=ON",
            "-Dprotobuf_WITH_ZLIB=OFF")
        run("cmake", "--build", build, "--target", "libprotobuf")
        lib = self.place(next(build.glob("libprotobuf*.lib")), name)
        self.probe(name, "protobuf3_probe.cpp", [root / "src"], [lib],
                   flags=["/EHsc", "/std:c++17"])

    def openssl(self, name, version):
        package = self.nuget("openssl-native", version)
        native = package / f"lib/win-{self.arch}/native"
        # The newest toolset variant sorts last.
        libs = [sorted(native.glob(f"lib{part}_static*.lib"))[-1] for part in ("ssl", "crypto")]
        self.probe(name, "openssl_probe.c", [package / "include"],
                   [*libs, "crypt32.lib", "ws2_32.lib", "advapi32.lib", "user32.lib"])

    def boost(self, name, toolset, version):
        includes = self.nuget("boost", version) / "lib/native/include"
        width = "x64" if self.arch == "x64" else "x32"
        tag = "_".join(version.split(".")[:2])
        libs = []
        for part in BOOST_PARTS:
            package = self.nuget(f"boost_{part}-{toolset}", version)
            libs.append(next(package.rglob(f"libboost_{part}-{toolset}-mt-s-{width}-{tag}.lib")))
        self.probe(name, "boost7_probe.cpp", [includes], libs,
                   flags=["/EHsc", "/DBOOST_ALL_NO_LIB"])


def tasks(b: Builder):
    if b.arch == "arm64":
        return [lambda: b.openssl("heldssl354", "3.5.4")]  # 3.5.3 has no ARM64 build
    jobs = []
    for name, kind, version, opt in TRAINING + HELD_OUT:
        if name == "pb321" and b.arch == "x86":
            continue  # already published
        jobs.append(lambda n=name, k=kind, v=version, o=opt: getattr(b, k)(n, v, o))
    jobs += [lambda: b.openssl("ssl355", "3.5.5"),
             lambda: b.openssl("heldssl353", "3.5.3"),
             lambda: b.openssl("heldssl3013", "3.0.13"),
             lambda: b.openssl("heldssl111", "1.2.0"),
             lambda: b.boost("boost170", "vc140", "1.70.0"),
             lambda: b.boost("heldboost171", "vc140", "1.71.0"),
             lambda: b.boost("heldboost173", "vc142", "1.73.0")]
    return jobs


def main(argv=None) -> int:
    parser = argparse.ArgumentParser(description=__doc__.split("\n\n")[0])
    parser.add_argument("arch", choices=("x86", "x64", "arm64"))
    parser.add_argument("--output", type=Path, required=True)
    parser.add_argument("--work", type=Path, required=True)
    args = parser.parse_args(argv)
    builder = Builder(args.arch, args.output, args.work)
    failed = []
    for task in tasks(builder):
        try:
            task()
        except (OSError, RuntimeError, StopIteration, IndexError, subprocess.SubprocessError,
                zipfile.BadZipFile, tarfile.TarError) as error:
            print("FAILED:", repr(error), flush=True)
            failed.append(repr(error))
    (builder.out / "failed.txt").write_text("\n".join(failed))
    return 1 if failed else 0


if __name__ == "__main__":
    sys.exit(main())
