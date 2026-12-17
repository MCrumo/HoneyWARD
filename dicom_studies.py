#!/usr/bin/env python3
"""Synthetic DICOM studies for the site's patients.

    dicom_studies.py CENSUS.json OUTDIR --seed SEED [--archive ARCHIVE.json] [--institution NAME]

ICU census: one recent portable AP chest radiograph per patient, the most
common imaging examination in an ICU. Archive (patients discharged or from other
departments): one to three studies each over the last two years, mixed
modalities (radiography, CT, ultrasound), so that the PACS looks like an
archive in use and not like a fresh install. Identity fields come from the patient list (PatientID,
PatientName, PatientBirthDate, PatientSex), so the PACS carries the same
honeytokens as the serial devices. Each study also gets its own accession
number and UIDs, which are honeytokens as well; they are written to
OUTDIR/studies.json for the site lock file.

UIDs use the 2.25 root (UUID-derived, ISO/IEC 9834-8), which needs no
registered organisation root and is what many systems without one do.
The pixel data is a procedural image (soft-tissue ellipse, darker lung
fields, spine, ribs, noise); it belongs to nobody. UIDs, accession numbers
and images are deterministic for a given seed; study dates are placed in the
days before generation, so that the studies look recent.
"""
import argparse
import datetime as dt
import hashlib
import json
import os
import random
import sys

try:
    import numpy as np
    import pydicom
    from pydicom.dataset import FileDataset, FileMetaDataset
    from pydicom.uid import ExplicitVRLittleEndian
except ImportError:
    sys.exit("dicom_studies needs numpy and pydicom")

DX_STORAGE = "1.2.840.10008.5.1.4.1.1.1.1"      # Digital X-Ray Image Storage - For Presentation


def uid(seed, *parts):
    """Deterministic 2.25 UID (a UUID-sized integer from a hash)."""
    h = hashlib.sha256("/".join([str(seed), *map(str, parts)]).encode()).digest()[:16]
    return "2.25." + str(int.from_bytes(h, "big"))


def blur(img, sigma):
    """Gaussian blur through the FFT (numpy only)."""
    n = img.shape[0]
    f = np.fft.fftfreq(n)
    g = np.exp(-2 * (np.pi * sigma) ** 2 * (f[:, None] ** 2 + f[None, :] ** 2))
    return np.real(np.fft.ifft2(np.fft.fft2(img) * g))


def chest_image(r, size=1024):
    """A plausible-looking, entirely synthetic AP chest radiograph (12-bit).

    Built from smooth anatomical shapes (body, lungs with domed diaphragm,
    heart, spine, ribs curving down laterally, clavicles), low-frequency lung
    texture and quantum noise. It is not anatomically exact; it only has to pass
    a first glance in a viewer."""
    rng = np.random.default_rng(r.randrange(2**32))
    y, x = np.mgrid[0:size, 0:size] / size
    # trunk: wide at the shoulders, narrowing towards the abdomen (superellipse)
    half = 0.47 - 0.06 * np.clip(y - 0.3, 0, None)
    body = ((np.abs(x - 0.5) / half) ** 4 + ((y - 0.62) / 0.66) ** 4 < 1).astype(float)
    img = 1650 * body
    lungs = np.zeros_like(img)
    for side, cx in ((-1, 0.31 + r.uniform(-0.01, 0.01)), (1, 0.70 + r.uniform(-0.01, 0.01))):
        dome = 0.71 + (0.025 if side > 0 else 0) - 0.07 * ((x - cx) / 0.15) ** 2   # diaphragm
        inside = (((x - cx) / 0.165) ** 2 + ((y - 0.43) / 0.33) ** 2 < 1) & (y < dome)
        lungs = np.maximum(lungs, inside)
    lungs = blur(lungs, 4)
    texture = blur(rng.normal(0, 1, img.shape), 12)           # vessels and lung markings
    img -= lungs * (950 + 90 * texture / texture.std() - 250 * (y - 0.4))  # denser towards the hila
    heart = (((x - 0.57) / 0.14) ** 2 + ((y - 0.61) / 0.13) ** 2 < 1).astype(float)
    img += 650 * blur(heart, 10)
    img += 420 * blur(((np.abs(x - 0.5) < 0.04) & (y > 0.06)).astype(float), 2)   # spine
    ribs = np.zeros_like(img)
    for k in range(10):                                       # posterior ribs, across the lungs
        y0 = 0.17 + k * 0.053
        curve = y0 + 0.30 * (x - 0.5) ** 2 + 0.02 * np.abs(x - 0.5)
        ribs += (np.abs(y - curve) < 0.010) & (np.abs(x - 0.5) > 0.045) & (np.abs(x - 0.5) < 0.39)
    img += 230 * blur(ribs * body, 2)
    for side in (-1, 1):                                      # clavicles
        xc = 0.5 + side * 0.18
        img += 330 * blur(((np.abs(y - (0.14 - 0.09 * (x - xc) * side)) < 0.012)
                           & (np.abs(x - xc) < 0.16)).astype(float), 2)
    img = blur(img, 2.5) + rng.normal(0, 25, img.shape)
    img = np.clip(img + 600 + r.gauss(0, 40), 0, 4095)
    return img.astype(np.uint16)


# Study kinds: modality, SOP class, description, body part, view/series, image maker,
# images per series, vendor and model. Descriptions in Spanish, as a Spanish PACS shows them.
CT_STORAGE = "1.2.840.10008.5.1.4.1.1.2"
US_STORAGE = "1.2.840.10008.5.1.4.1.1.6.1"
KINDS = {
    "icu-chest": ("DX", DX_STORAGE, "TORAX PORTATIL AP", "CHEST", "AP SUPINO", "chest", 1),
    "dx-chest": ("DX", DX_STORAGE, "RX TORAX PA Y LATERAL", "CHEST", "PA", "chest", 1),
    "dx-knee": ("DX", DX_STORAGE, "RX RODILLA AP Y LATERAL", "KNEE", "AP", "knee", 1),
    "ct-head": ("CT", CT_STORAGE, "TC CRANEO SIN CONTRASTE", "HEAD", "AXIAL 5MM", "ct_head", 4),
    "ct-abdomen": ("CT", CT_STORAGE, "TC ABDOMEN Y PELVIS CON CONTRASTE", "ABDOMEN", "AXIAL 5MM",
                   "ct_abdomen", 4),
    "us-abdomen": ("US", US_STORAGE, "ECOGRAFIA ABDOMINAL", "ABDOMEN", "ABDOMEN", "us", 2),
}
# Archive mix: about 55% radiography, 25% CT, 20% ultrasound.
ARCHIVE_MIX = [("dx-chest", 40), ("dx-knee", 15), ("ct-head", 12), ("ct-abdomen", 13), ("us-abdomen", 20)]
VENDORS = {"DX": ("Carestream Health", "DRX-Evolution Plus"), "CT": ("SIEMENS", "SOMATOM go.Up"),
           "US": ("GE Healthcare", "LOGIQ E10")}
# Departments that would order each kind of study.
ORDERED_BY = {
    "dx-chest": ["URGENCIAS", "NEUMOLOGIA", "MEDICINA INTERNA"],
    "dx-knee": ["TRAUMATOLOGIA", "URGENCIAS"],
    "ct-head": ["URGENCIAS", "NEUROLOGIA"],
    "ct-abdomen": ["CIRUGIA GENERAL", "DIGESTIVO", "URGENCIAS"],
    "us-abdomen": ["DIGESTIVO", "MEDICINA INTERNA", "URGENCIAS"],
}


def knee_image(r, size=512):
    rng = np.random.default_rng(r.randrange(2**32))
    y, x = np.mgrid[0:size, 0:size] / size
    soft = (np.abs(x - 0.5) < 0.30 - 0.05 * np.abs(y - 0.5)).astype(float)
    femur = (np.abs(x - 0.5) < 0.10 + 0.06 * np.clip(y - 0.30, 0, 0.15) / 0.15) & (y < 0.47)
    tibia = (np.abs(x - 0.5) < 0.15 - 0.05 * np.clip(y - 0.53, 0, 0.2) / 0.2) & (y > 0.53)
    patella = ((x - 0.5) / 0.06) ** 2 + ((y - 0.42) / 0.05) ** 2 < 1
    img = 900 * soft + 1300 * blur((femur | tibia).astype(float), 2) + 400 * patella
    img = blur(img, 2) + rng.normal(0, 30, img.shape) + 500
    return np.clip(img, 0, 4095).astype(np.uint16)


def ct_image(r, kind, z, size=256):
    """Axial CT slice in HU, stored with RescaleIntercept -1024."""
    rng = np.random.default_rng(r.randrange(2**32))
    y, x = np.mgrid[0:size, 0:size] / size
    hu = np.full((size, size), -1000.0)
    if kind == "ct_head":
        rad = 0.36 - 0.03 * z
        skull = ((x - 0.5) / rad) ** 2 + ((y - 0.5) / (rad * 1.2)) ** 2
        hu[skull < 1.0] = 1000
        hu[skull < 0.85] = 35 + rng.normal(0, 3, hu.shape)[skull < 0.85]
        vent = (((np.abs(x - 0.5) - 0.04) / 0.03) ** 2 + ((y - 0.48) / 0.09) ** 2 < 1)
        hu[vent & (skull < 0.85)] = 8
    else:
        body = ((x - 0.5) / 0.42) ** 2 + ((y - 0.52) / 0.30) ** 2
        hu[body < 1] = -90                                          # fat
        hu[body < 0.75] = 45                                        # muscle and organs
        hu[((x - 0.36) / 0.16) ** 2 + ((y - 0.47) / 0.12) ** 2 < 1] = 65    # liver
        for cx in (0.38, 0.62):                                     # kidneys
            hu[((x - cx) / 0.05) ** 2 + ((y - 0.62) / 0.06) ** 2 < 1] = 150
        hu[((x - 0.5) / 0.045) ** 2 + ((y - 0.70) / 0.045) ** 2 < 1] = 700    # vertebra
        hu[((x - 0.53) / 0.02) ** 2 + ((y - 0.58) / 0.02) ** 2 < 1] = 250     # aorta, contrast
    hu = blur(hu, 1) + rng.normal(0, 8, hu.shape)
    return np.clip(hu + 1024, 0, 4095).astype(np.uint16)


def us_image(r, size=512):
    """B-mode ultrasound frame: sector, speckle, a darker organ."""
    rng = np.random.default_rng(r.randrange(2**32))
    y, x = np.mgrid[0:size, 0:size] / size
    ang, dist = np.arctan2(x - 0.5, y + 0.05), np.hypot(x - 0.5, y + 0.05)
    sector = (np.abs(ang) < 0.6) & (dist > 0.1) & (dist < 0.95)
    speckle = blur(rng.rayleigh(1.0, (size, size)), 1.2)
    organ = ((x - 0.5 + r.uniform(-0.1, 0.1)) / 0.22) ** 2 + ((y - 0.5) / 0.15) ** 2 < 1
    img = sector * (70 + 45 * speckle * (1 - 0.5 * dist) - 35 * organ)
    return np.clip(img, 0, 255).astype(np.uint8)


def image(r, maker, n, size):
    if maker == "chest":
        return chest_image(r, size)
    if maker == "knee":
        return knee_image(r, min(size, 512))
    if maker.startswith("ct_"):
        return ct_image(r, maker, n)
    return us_image(r)


def study(p, kind, seed, args, r, when, dept, size, outdir):
    modality, sop_class, desc, part, series_desc, maker, count = KINDS[kind]
    tag = f"{p['id']}/{kind}/{when:%Y%m%d%H%M}"
    st, se = uid(seed, tag, "study"), uid(seed, tag, "series")
    acc = f"{when:%y}{r.randrange(10**6, 10**7)}"
    vendor, model = VENDORS[modality]
    study_id = str(r.randrange(1000, 99999))
    files = []
    for n in range(count):
        sop = uid(seed, tag, "sop", n)
        meta = FileMetaDataset()
        meta.MediaStorageSOPClassUID = sop_class
        meta.MediaStorageSOPInstanceUID = sop
        meta.TransferSyntaxUID = ExplicitVRLittleEndian
        ds = FileDataset(None, {}, file_meta=meta, preamble=b"\0" * 128)
        ds.SOPClassUID, ds.SOPInstanceUID = sop_class, sop
        ds.StudyInstanceUID, ds.SeriesInstanceUID = st, se
        ds.PatientID = p["id"]
        ds.IssuerOfPatientID = args.issuer
        ds.PatientName = f"{p['family']}^{p['given']}"
        ds.PatientBirthDate = p["dob"]
        ds.PatientSex = p["sex"]
        ds.StudyDate = ds.SeriesDate = ds.ContentDate = f"{when:%Y%m%d}"
        ds.StudyTime = ds.SeriesTime = ds.ContentTime = f"{when:%H%M%S}"
        ds.AccessionNumber = acc
        ds.StudyID = study_id
        ds.StudyDescription = desc
        ds.SeriesDescription = series_desc
        ds.Modality = modality
        ds.BodyPartExamined = part
        ds.SeriesNumber, ds.InstanceNumber = 1, n + 1
        ds.InstitutionName = args.institution
        ds.InstitutionalDepartmentName = dept
        ds.StationName = f"{modality}{r.randrange(1, 4):02d}" if kind != "icu-chest" else args.station
        ds.Manufacturer, ds.ManufacturerModelName = vendor, model
        ds.ReferringPhysicianName = ""
        img = image(r, maker, n, size)
        ds.Rows, ds.Columns = img.shape
        ds.SamplesPerPixel, ds.PhotometricInterpretation = 1, "MONOCHROME2"
        if img.dtype == np.uint8:
            ds.BitsAllocated, ds.BitsStored, ds.HighBit = 8, 8, 7
        else:
            ds.BitsAllocated, ds.BitsStored, ds.HighBit = 16, 12, 11
        ds.PixelRepresentation = 0
        if modality == "CT":
            ds.RescaleIntercept, ds.RescaleSlope = "-1024", "1"
            ds.WindowCenter, ds.WindowWidth = ("40", "80") if maker == "ct_head" else ("50", "400")
            ds.SliceThickness, ds.PixelSpacing = "5", ["0.9", "0.9"]
            ds.ImagePositionPatient = ["-115", "-115", str(-5 * n)]
            ds.ImageOrientationPatient = ["1", "0", "0", "0", "1", "0"]
            ds.KVP = "120"
            ds.ImageType = ["ORIGINAL", "PRIMARY", "AXIAL"]
        elif modality == "DX":
            ds.PixelSpacing = ["0.15", "0.15"] if img.shape[0] > 600 else ["0.3", "0.3"]
            ds.WindowCenter, ds.WindowWidth = "1600", "2800"
            ds.ViewPosition = series_desc.split()[0]
            ds.PresentationIntentType = "FOR PRESENTATION"
            ds.ImageType = ["DERIVED", "PRIMARY"]
            ds.KVP = str(r.choice([70, 85, 90, 95]))
        else:
            ds.ImageType = ["ORIGINAL", "PRIMARY", "ABDOMINAL"]
        ds.PixelData = img.tobytes()
        path = os.path.join(outdir, f"{p['id']}_{when:%Y%m%d%H%M}_{n + 1}.dcm")
        try:
            ds.save_as(path, enforce_file_format=True)        # pydicom 3
        except TypeError:
            ds.save_as(path, write_like_original=False)       # pydicom 2
        files.append(os.path.basename(path))
    return {"patient": p["id"], "modality": modality, "description": desc, "accession": acc,
            "study_uid": st, "date": f"{when:%Y-%m-%d %H:%M}", "department": dept, "files": files}


def main():
    ap = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    ap.add_argument("patients", help="ICU census: one recent portable chest film each")
    ap.add_argument("outdir")
    ap.add_argument("--archive", help="archive patients: 1-3 older studies each, mixed modalities")
    ap.add_argument("--seed", required=True)
    ap.add_argument("--institution", default="HOSPITAL")
    ap.add_argument("--issuer", default="HOSP")
    ap.add_argument("--station", default="DRX-UCI")
    ap.add_argument("--days", type=int, default=6, help="ICU films spread over the last N days")
    ap.add_argument("--archive-days", type=int, default=730, help="archive spread over N days")
    args = ap.parse_args()
    os.makedirs(args.outdir, exist_ok=True)
    with open(args.patients) as f:
        census = json.load(f)
    archive = []
    if args.archive:
        with open(args.archive) as f:
            archive = json.load(f)
    r = random.Random(f"{args.seed}/dicom")
    today = dt.datetime.now().replace(minute=0, second=0, microsecond=0)
    out = []
    for p in census:
        # ICU portable films are taken early in the morning
        when = today.replace(hour=r.choice([6, 7, 8])) - dt.timedelta(days=r.randrange(args.days),
                                                                     minutes=-r.randrange(60))
        out.append(study(p, "icu-chest", args.seed, args, r, when, p["location"].split("^")[0],
                         1024, args.outdir))
    kinds, weights = zip(*ARCHIVE_MIX)
    for p in archive:
        for _ in range(r.choice([1, 1, 1, 2, 2, 3])):
            when = (today - dt.timedelta(days=r.randrange(7, args.archive_days))).replace(
                hour=r.randrange(8, 20), minute=r.randrange(60))
            kind = r.choices(kinds, weights)[0]
            out.append(study(p, kind, args.seed, args, r, when, r.choice(ORDERED_BY[kind]),
                             512, args.outdir))
    with open(os.path.join(args.outdir, "studies.json"), "w") as f:
        json.dump(out, f, indent=2)
    n = sum(len(x["files"]) for x in out)
    print(f"{len(out)} studies ({n} images) for {len(census)} ICU and {len(archive)} archive patients "
          f"in {args.outdir}")


if __name__ == "__main__":
    main()
