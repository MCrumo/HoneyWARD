-- Medical honeypot: records the DICOM requests that reach Orthanc, one JSON object per
-- line, for the site's collector. Zeek sees the DICOM connections but does not parse the
-- protocol; HTTP (web and REST) is plaintext and Zeek records it in full, so it is not
-- repeated here. Loaded through "LuaScripts" in orthanc.json; the log directory is a
-- volume of the site (pacs/logs).

local LOG = "/var/log/mh/orthanc-events.jsonl"

local function encode(v)
  local t = type(v)
  if t == "table" then
    local parts, is_list = {}, (#v > 0)
    if is_list then
      for _, x in ipairs(v) do parts[#parts + 1] = encode(x) end
      return "[" .. table.concat(parts, ",") .. "]"
    end
    for k, x in pairs(v) do parts[#parts + 1] = encode(tostring(k)) .. ":" .. encode(x) end
    return "{" .. table.concat(parts, ",") .. "}"
  elseif t == "string" then
    return '"' .. v:gsub('[%c"\\]', function(c)
      return string.format("\\u%04x", string.byte(c))
    end) .. '"'
  elseif t == "number" or t == "boolean" then
    return tostring(v)
  end
  return "null"
end

local function emit(rec)
  rec["ts"] = os.time()
  local f = io.open(LOG, "a")
  if f then
    f:write(encode(rec), "\n")
    f:close()
  end
end

local function origin_fields(rec, origin)
  rec["ip"] = origin["RemoteIp"]
  rec["calling_aet"] = origin["RemoteAet"]
  rec["called_aet"] = origin["CalledAet"]
  rec["origin"] = origin["RequestOrigin"]
  return rec
end

-- C-FIND (patient/study/series/instance queries); the query is passed on unchanged
function IncomingFindRequestFilter(query, origin)
  emit(origin_fields({ event = "c-find", query = query }, origin))
  return query
end

-- Modality worklist queries
function IncomingWorklistRequestFilter(query, origin)
  emit(origin_fields({ event = "worklist", query = query }, origin))
  return query
end

-- An instance received over DICOM (C-STORE) or uploaded through REST; accepted
function ReceivedInstanceFilter(dicom, origin, info)
  local rec = origin_fields({ event = "store" }, origin)
  rec["patient_id"] = dicom["PatientID"]
  rec["patient_name"] = dicom["PatientName"]
  rec["study_uid"] = dicom["StudyInstanceUID"]
  rec["modality"] = dicom["Modality"]
  rec["sop_class"] = dicom["SOPClassUID"]
  emit(rec)
  return true
end
