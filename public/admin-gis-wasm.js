/* Browser-side GIS Upload & UTM 42N Converter for Cloudflare Workers Free Tier
   Supports: .zip (File Geodatabase .gdb or Shapefile), .gpkg, .geojson/.json, .kml */
(function (global) {
  "use strict";

  const Q = 10; // decimetres in EPSG:32642
  const JSZIP_URL = "https://cdn.jsdelivr.net/npm/jszip@3.10.1/dist/jszip.min.js";
  const PROJ4_URL = "https://cdn.jsdelivr.net/npm/proj4@2.11.0/dist/proj4.js";
  const GDAL_BASE = "https://cdn.jsdelivr.net/npm/gdal3.js@2.8.1/dist/package";
  const GDAL_JS_URL = GDAL_BASE + "/gdal3.js";
  const EPSG_32642_DEF = "+proj=utm +zone=42 +datum=WGS84 +units=m +no_defs";

  const loadedScripts = new Map();
  function loadScript(url) {
    if (loadedScripts.has(url)) return loadedScripts.get(url);
    const p = new Promise((resolve, reject) => {
      const s = document.createElement("script");
      s.src = url;
      s.async = true;
      s.onload = () => resolve();
      s.onerror = () => reject(new Error("Could not download library: " + url));
      document.head.appendChild(s);
    });
    loadedScripts.set(url, p);
    return p;
  }

  let gdalPromise = null;
  async function getGdal(onProgress) {
    if (!gdalPromise) {
      onProgress && onProgress(15, "Loading GDAL WebAssembly reader (~40 MB, cached after first use)…");
      gdalPromise = (async () => {
        await loadScript(GDAL_JS_URL);
        if (typeof global.initGdalJs !== "function") {
          throw new Error("GDAL WebAssembly loader did not initialize.");
        }
        return global.initGdalJs({ path: GDAL_BASE, useWorker: false });
      })().catch((err) => {
        gdalPromise = null;
        throw err;
      });
    }
    return gdalPromise;
  }

  function fsRmrf(FS, p) {
    try {
      const st = FS.stat(p);
      if (FS.isDir(st.mode)) {
        for (const n of FS.readdir(p)) {
          if (n !== "." && n !== "..") fsRmrf(FS, p + "/" + n);
        }
        FS.rmdir(p);
      } else {
        FS.unlink(p);
      }
    } catch (_) {
      // ignore missing paths
    }
  }

  /* ---- Coordinate & Geometry Helpers (EPSG:32642) ---- */
  function encRing(ring) {
    const out = [];
    let px = 0;
    let py = 0;
    for (let i = 0; i < ring.length; i++) {
      const x = Math.round(ring[i][0] * Q);
      const y = Math.round(ring[i][1] * Q);
      if (i === 0) {
        out.push(x, y);
      } else {
        if (x === px && y === py) continue;
        out.push(x - px, y - py);
      }
      px = x;
      py = y;
    }
    return out;
  }

  function decRing(c) {
    if (!c || c.length < 2) return [];
    const out = [];
    let x = c[0];
    let y = c[1];
    out.push([x / Q, y / Q]);
    for (let i = 2; i < c.length; i += 2) {
      x += c[i];
      y += c[i + 1];
      out.push([x / Q, y / Q]);
    }
    return out;
  }

  function encPolys(geom) {
    const polys = geom.type === "Polygon" ? [geom.coordinates] : geom.coordinates;
    return polys
      .map((poly) => poly.map((r) => encRing(r)).filter((r) => r.length >= 6))
      .filter((poly) => poly.length > 0);
  }

  function ringArea(r) {
    let sum = 0;
    for (let i = 0; i < r.length - 1; i++) {
      sum += r[i][0] * r[i + 1][1] - r[i + 1][0] * r[i][1];
    }
    if (r.length > 2 && (r[0][0] !== r[r.length - 1][0] || r[0][1] !== r[r.length - 1][1])) {
      const last = r[r.length - 1];
      sum += last[0] * r[0][1] - r[0][0] * last[1];
    }
    return Math.abs(sum) * 0.5;
  }

  function geomAreaM2(geom) {
    const polys = geom.type === "Polygon" ? [geom.coordinates] : geom.coordinates;
    let total = 0;
    for (const poly of polys) {
      if (!poly.length) continue;
      total += ringArea(poly[0]);
      for (let h = 1; h < poly.length; h++) total -= ringArea(poly[h]);
    }
    return Math.max(0, total);
  }

  function bboxOfPolys(polys) {
    let minX = Infinity, minY = Infinity, maxX = -Infinity, maxY = -Infinity;
    for (const poly of polys) {
      for (const p of poly[0] || []) {
        if (p[0] < minX) minX = p[0];
        if (p[1] < minY) minY = p[1];
        if (p[0] > maxX) maxX = p[0];
        if (p[1] > maxY) maxY = p[1];
      }
    }
    return [minX, minY, maxX, maxY];
  }

  function pointInRing(pt, ring) {
    let inside = false;
    for (let i = 0, j = ring.length - 1; i < ring.length; j = i++) {
      const xi = ring[i][0], yi = ring[i][1];
      const xj = ring[j][0], yj = ring[j][1];
      const intersect = yi > pt[1] !== yj > pt[1] && pt[0] < ((xj - xi) * (pt[1] - yi)) / (yj - yi + 1e-12) + xi;
      if (intersect) inside = !inside;
    }
    return inside;
  }

  function pointInPoly(pt, poly) {
    if (!poly.length || !pointInRing(pt, poly[0])) return false;
    for (let i = 1; i < poly.length; i++) {
      if (pointInRing(pt, poly[i])) return false;
    }
    return true;
  }

  function segIntersectT(a, b, c, d) {
    const dx1 = b[0] - a[0], dy1 = b[1] - a[1];
    const dx2 = d[0] - c[0], dy2 = d[1] - c[1];
    const denom = dx1 * dy2 - dy1 * dx2;
    if (Math.abs(denom) < 1e-12) return null;
    const t = ((c[0] - a[0]) * dy2 - (c[1] - a[1]) * dx2) / denom;
    const u = ((c[0] - a[0]) * dy1 - (c[1] - a[1]) * dx1) / denom;
    if (t >= 0 && t <= 1 && u >= 0 && u <= 1) return t;
    return null;
  }

  function lineLengthInsidePolys(linePts, polys) {
    let total = 0;
    for (let i = 0; i < linePts.length - 1; i++) {
      const a = linePts[i], b = linePts[i + 1];
      const segLen = Math.hypot(b[0] - a[0], b[1] - a[1]);
      if (!segLen) continue;
      const ts = [0, 1];
      for (const poly of polys) {
        for (const ring of poly) {
          for (let j = 0; j < ring.length - 1; j++) {
            const t = segIntersectT(a, b, ring[j], ring[j + 1]);
            if (t !== null) ts.push(t);
          }
        }
      }
      ts.sort((x, y) => x - y);
      for (let k = 0; k < ts.length - 1; k++) {
        if (ts[k + 1] - ts[k] < 1e-5) continue;
        const midT = (ts[k] + ts[k + 1]) * 0.5;
        const mid = [a[0] + (b[0] - a[0]) * midT, a[1] + (b[1] - a[1]) * midT];
        if (polys.some((poly) => pointInPoly(mid, poly))) {
          total += segLen * (ts[k + 1] - ts[k]);
        }
      }
    }
    return total;
  }

  let cachedRoadLines = null;
  async function loadRoadLines() {
    if (cachedRoadLines) return cachedRoadLines;
    try {
      const res = await fetch("api/gis", { credentials: "same-origin" });
      if (!res.ok) return [];
      const data = await res.json();
      cachedRoadLines = (data.lines || []).map((l) => {
        const pts = decRing(l[2]);
        let minX = Infinity, minY = Infinity, maxX = -Infinity, maxY = -Infinity;
        for (const p of pts) {
          if (p[0] < minX) minX = p[0];
          if (p[1] < minY) minY = p[1];
          if (p[0] > maxX) maxX = p[0];
          if (p[1] > maxY) maxY = p[1];
        }
        return { cls: l[0], name: l[1] || "", pts, bbox: [minX, minY, maxX, maxY] };
      });
      return cachedRoadLines;
    } catch {
      return [];
    }
  }

  function detectRoadParcel(geom, areaM2, roadLines) {
    const polys = geom.type === "Polygon" ? [geom.coordinates] : geom.coordinates;
    const bb = bboxOfPolys(polys);
    const dia = Math.hypot(bb[2] - bb[0], bb[3] - bb[1]);
    if (!dia) return { isRoad: false, roadName: "" };
    let bestLen = 0;
    let bestName = "";
    for (const r of roadLines) {
      if (r.bbox[2] < bb[0] || r.bbox[0] > bb[2] || r.bbox[3] < bb[1] || r.bbox[1] > bb[3]) continue;
      const len = lineLengthInsidePolys(r.pts, polys);
      if (len > bestLen) {
        bestLen = len;
        bestName = r.name;
      }
    }
    if (bestLen >= Math.max(15, 0.6 * dia) && areaM2 / bestLen <= 25) {
      return { isRoad: true, roadName: bestName };
    }
    return { isRoad: false, roadName: "" };
  }

  /* ---- Convex / Outer Boundary Fallback for Parcels ---- */
  function convexHull(pts) {
    if (pts.length < 3) return pts;
    const sorted = pts.slice().sort((a, b) => a[0] - b[0] || a[1] - b[1]);
    const cross = (o, a, b) => (a[0] - o[0]) * (b[1] - o[1]) - (a[1] - o[1]) * (b[0] - o[0]);
    const lower = [];
    for (const p of sorted) {
      while (lower.length >= 2 && cross(lower[lower.length - 2], lower[lower.length - 1], p) <= 0) lower.pop();
      lower.push(p);
    }
    const upper = [];
    for (let i = sorted.length - 1; i >= 0; i--) {
      const p = sorted[i];
      while (upper.length >= 2 && cross(upper[upper.length - 2], upper[upper.length - 1], p) <= 0) upper.pop();
      upper.push(p);
    }
    lower.pop();
    upper.pop();
    const hull = lower.concat(upper);
    if (hull.length >= 3) hull.push(hull[0]);
    return hull;
  }

  /* ---- Fast GeoJSON reader (skips 40 MB GDAL download for plain WGS84/UTM GeoJSON) ---- */
  async function tryFastGeoJson(file, onProgress) {
    const ext = file.name.split(".").pop().toLowerCase();
    if (ext !== "geojson" && ext !== "json") return null;
    onProgress && onProgress(35, "Parsing GeoJSON in browser…");
    const raw = JSON.parse(await file.text());
    const features = raw.type === "FeatureCollection" ? raw.features : raw.type === "Feature" ? [raw] : [];
    const fields = [...new Set(features.flatMap((f) => Object.keys(f.properties || {})))];
    let sampleCoord = null;
    for (const f of features) {
      if (!f.geometry || !f.geometry.coordinates) continue;
      let c = f.geometry.coordinates;
      while (Array.isArray(c) && Array.isArray(c[0])) c = c[0];
      if (Array.isArray(c) && typeof c[0] === "number") {
        sampleCoord = c;
        break;
      }
    }
    const isLonLat = sampleCoord && Math.abs(sampleCoord[0]) <= 180 && Math.abs(sampleCoord[1]) <= 90;
    let reprojected = features;
    if (isLonLat) {
      onProgress && onProgress(65, "Reprojecting WGS 84 to UTM 42N…");
      await loadScript(PROJ4_URL);
      const fwd = global.proj4("EPSG:4326", EPSG_32642_DEF);
      const txCoords = (c) => (typeof c[0] === "number" ? fwd.forward([c[0], c[1]]) : c.map(txCoords));
      reprojected = features.map((f) =>
        f.geometry ? { ...f, geometry: { type: f.geometry.type, coordinates: txCoords(f.geometry.coordinates) } } : f
      );
    }
    const geomType = (features.find((f) => f.geometry)?.geometry?.type) || "Polygon";
    return {
      kind: "fast-geojson",
      layers: [{ name: file.name.replace(/\.(geo)?json$/i, ""), count: features.length, geom: geomType, fields }],
      featuresByLayer: new Map([[file.name.replace(/\.(geo)?json$/i, ""), reprojected]]),
    };
  }

  /* ---- Inspect File (.zip GDB/SHP, .gpkg, .kml, .geojson) ---- */
  let jobSeq = 0;
  async function inspectFile(file, onProgress) {
    const fast = await tryFastGeoJson(file, onProgress);
    if (fast) {
      onProgress && onProgress(100, "Ready.");
      return fast;
    }

    const ext = "." + (file.name.split(".").pop() || "").toLowerCase();
    const gdal = await getGdal(onProgress);
    const FS = gdal.Module.FS;
    const jobDir = "/upload_" + (++jobSeq);
    FS.mkdirTree(jobDir);

    let target = "";
    try {
      if (ext === ".zip") {
        onProgress && onProgress(45, "Extracting archive in browser…");
        await loadScript(JSZIP_URL);
        const zip = await global.JSZip.loadAsync(await file.arrayBuffer());
        const entries = Object.values(zip.files).filter((z) => !z.dir && !z.name.startsWith("__MACOSX"));
        const gdbEntry = entries.find((z) => /\.gdb\//i.test(z.name));
        const shpEntry = entries.find((z) => /\.shp$/i.test(z.name));
        const otherEntry = entries.find((z) => /\.(gpkg|geojson|json|kml)$/i.test(z.name));

        if (gdbEntry) {
          const gdbPrefix = gdbEntry.name.slice(0, gdbEntry.name.toLowerCase().indexOf(".gdb/") + 5);
          const gdbName = gdbPrefix.replace(/\/$/, "").split("/").pop();
          target = jobDir + "/" + gdbName;
          FS.mkdirTree(target);
          for (const e of entries) {
            if (!e.name.startsWith(gdbPrefix)) continue;
            const inner = e.name.slice(gdbPrefix.length).split("/").pop();
            if (inner) FS.writeFile(target + "/" + inner, new Uint8Array(await e.async("arraybuffer")));
          }
        } else if (shpEntry) {
          const dirPrefix = shpEntry.name.includes("/") ? shpEntry.name.slice(0, shpEntry.name.lastIndexOf("/") + 1) : "";
          const stem = shpEntry.name.slice(dirPrefix.length).replace(/\.shp$/i, "");
          for (const e of entries) {
            if (!e.name.startsWith(dirPrefix)) continue;
            const base = e.name.slice(dirPrefix.length);
            if (!base.includes("/") && base.toLowerCase().startsWith(stem.toLowerCase() + ".")) {
              FS.writeFile(jobDir + "/" + base, new Uint8Array(await e.async("arraybuffer")));
            }
          }
          target = jobDir + "/" + stem + ".shp";
        } else if (otherEntry) {
          const base = otherEntry.name.split("/").pop();
          target = jobDir + "/" + base;
          FS.writeFile(target, new Uint8Array(await otherEntry.async("arraybuffer")));
        } else {
          throw new Error("No .gdb folder, shapefile, GeoPackage, GeoJSON, or KML found inside the zip.");
        }
      } else {
        target = jobDir + "/" + file.name.replace(/[^a-zA-Z0-9._-]/g, "_");
        onProgress && onProgress(45, "Loading file into GDAL reader…");
        FS.writeFile(target, new Uint8Array(await file.arrayBuffer()));
      }

      onProgress && onProgress(75, "Reading layer metadata…");
      const opened = await gdal.open(target);
      const ds = opened.datasets[0];
      if (!ds) {
        throw new Error((opened.errors && opened.errors[0] && opened.errors[0].message) || "GDAL could not open this file.");
      }
      const layers = ((ds.info && ds.info.layers) || [])
        .filter((l) => l.geometryFields && l.geometryFields.length)
        .map((l) => ({
          name: l.name,
          count: l.featureCount || 0,
          geom: (l.geometryFields[0] && l.geometryFields[0].type) || "Geometry",
          fields: (l.fields || []).map((f) => f.name),
        }));

      onProgress && onProgress(100, "Ready.");
      return {
        kind: "gdal",
        gdal,
        FS,
        jobDir,
        ds,
        layers,
        dispose() {
          try { gdal.close(ds); } catch (_) {}
          fsRmrf(FS, jobDir);
        },
      };
    } catch (err) {
      fsRmrf(FS, jobDir);
      throw err;
    }
  }

  async function extractUtmFeatures(session, layerName, onProgress) {
    if (session.kind === "fast-geojson") {
      return session.featuresByLayer.get(layerName) || [];
    }
    onProgress && onProgress(25, `Reprojecting "${layerName}" to UTM Zone 42N (EPSG:32642)…`);
    const out = await session.gdal.ogr2ogr(session.ds, [
      "-f", "GeoJSON",
      "-t_srs", "EPSG:32642",
      "-lco", "COORDINATE_PRECISION=2",
      "-dim", "XY",
      "-makevalid",
      "-nln", "out_layer",
      layerName,
    ]);
    const bytes = await session.gdal.getFileBytes(out);
    const fc = JSON.parse(new TextDecoder().decode(bytes));
    return fc.features || [];
  }

  async function buildImportPayload(session, opts, onProgress) {
    const feats = await extractUtmFeatures(session, opts.layer, onProgress);
    const val = (f, k) => (k ? String((f.properties && f.properties[k]) ?? "").trim() : "");
    const polyOnly = (g) => g && /Polygon/i.test(g.type);
    const lineOnly = (g) => g && /LineString/i.test(g.type);

    if (opts.what === "parcels") {
      onProgress && onProgress(55, "Encoding khasra polygons & checking road land…");
      const roadLines = opts.roadField ? [] : await loadRoadLines();
      const groups = new Map();
      const hullPts = new Map();

      for (const f of feats) {
        if (!polyOnly(f.geometry)) continue;
        const area = opts.areaField ? val(f, opts.areaField) : opts.area;
        if (!area) continue;
        if (!groups.has(area)) {
          groups.set(area, []);
          hullPts.set(area, []);
        }
        const aM2 = Math.round(geomAreaM2(f.geometry) * 10) / 10;
        let isRoad = false;
        let roadName = val(f, opts.roadNameField);
        if (opts.roadField) {
          isRoad = /^(1|y|yes|true|road|street|gali)$/i.test(val(f, opts.roadField));
        } else if (roadLines.length) {
          const hit = detectRoadParcel(f.geometry, aM2, roadLines);
          isRoad = hit.isRoad;
          if (!roadName && hit.roadName) roadName = hit.roadName;
        }
        const enc = encPolys(f.geometry);
        if (!enc.length) continue;
        const entry = [val(f, opts.khasraField), aM2, isRoad ? 1 : 0, enc];
        if (roadName) entry.push(roadName);
        groups.get(area).push(entry);

        if (opts.updateBoundary) {
          const polys = f.geometry.type === "Polygon" ? [f.geometry.coordinates] : f.geometry.coordinates;
          const pts = hullPts.get(area);
          for (const poly of polys) {
            for (const p of poly[0] || []) pts.push([p[0], p[1]]);
          }
        }
      }

      const areas = [];
      for (const [name, p] of groups.entries()) {
        const obj = { n: name, p };
        if (opts.updateBoundary) {
          const hull = convexHull(hullPts.get(name) || []);
          obj.b = hull.length >= 4 ? [[encRing(hull)]] : [];
        }
        areas.push(obj);
      }
      onProgress && onProgress(85, "Uploading encoded ward data to Cloudflare…");
      return {
        what: "parcels",
        allowNew: !!opts.allowNew,
        updateBoundary: !!opts.updateBoundary,
        areas,
      };
    }

    if (opts.what === "boundary") {
      onProgress && onProgress(60, "Encoding ward / mouza boundaries…");
      const areas = [];
      for (const f of feats) {
        if (!polyOnly(f.geometry)) continue;
        const name = opts.areaField ? val(f, opts.areaField) : opts.area;
        if (!name) continue;
        const b = encPolys(f.geometry);
        if (b.length) areas.push({ n: name, b });
      }
      onProgress && onProgress(85, "Uploading boundaries to Cloudflare…");
      return { what: "boundary", allowNew: !!opts.allowNew, areas };
    }

    if (opts.what === "roads") {
      onProgress && onProgress(60, "Encoding road & street lines…");
      const lines = [];
      for (const f of feats) {
        if (!lineOnly(f.geometry)) continue;
        let cls = opts.roadClass === "" || opts.roadClass == null ? 2 : Number(opts.roadClass);
        if (opts.classField) {
          const v = val(f, opts.classField).toLowerCase();
          cls = /major|main|highway|national|0/.test(v) ? 0 : /minor|link|1/.test(v) ? 1 : 2;
        }
        const parts = f.geometry.type === "LineString" ? [f.geometry.coordinates] : f.geometry.coordinates;
        for (const pc of parts) {
          if (pc.length >= 2) lines.push([cls, val(f, opts.nameField), encRing(pc)]);
        }
      }
      onProgress && onProgress(85, "Uploading road lines to Cloudflare…");
      return {
        what: "roads",
        replaceRoads: !!opts.replaceRoads,
        roadClass: opts.roadClass,
        lines,
      };
    }

    throw new Error("Choose what the file holds.");
  }

  global.AdminGisWasm = { inspectFile, buildImportPayload };
})(window);
