import {
  ALL_BROWSER_MODEL_SPECS,
  BROWSER_TEXT_MODEL_SPEC,
  BROWSER_VISION_MODEL_SPEC,
  getHuggingFaceResolveUrl,
  getModelCandidatePrefixes,
  type BrowserModelSpec,
} from './model-specs.js';

export type ModelSourceKind = 'none' | 'download' | 'local_folder';

export interface StoredModelMeta {
  source: ModelSourceKind;
  sourceLabel: string;
  updatedAt: string | null;
}

export interface StoredModelInspection {
  spec: BrowserModelSpec;
  complete: boolean;
  downloadedBytes: number;
  missingFiles: string[];
  mismatchedFiles: string[];
}

export interface ModelTransferProgress {
  modelId: 'text' | 'vision';
  file: string;
  downloadedBytes: number;
  expectedBytes: number;
}

export interface FolderImportResult {
  folderName: string;
  importedModels: ('text' | 'vision')[];
  missingModels: { id: 'text' | 'vision'; missingFiles: string[] }[];
}

const OPFS_MODELS_ROOT = 'models';
const IDB_NAME = 'scam-shield-model-storage';
const IDB_STORE = 'meta';
const IDB_DIR_HANDLE_KEY = 'linkedDirHandle';
const IDB_META_KEY = 'modelMeta';

export const DEFAULT_MODEL_META: StoredModelMeta = {
  source: 'none',
  sourceLabel: 'Extension storage',
  updatedAt: null,
};

function openMetaDb(): Promise<IDBDatabase> {
  return new Promise((resolve, reject) => {
    const req = indexedDB.open(IDB_NAME, 1);
    req.onupgradeneeded = () => {
      const db = req.result;
      if (!db.objectStoreNames.contains(IDB_STORE)) {
        db.createObjectStore(IDB_STORE);
      }
    };
    req.onsuccess = () => resolve(req.result);
    req.onerror = () => reject(req.error ?? new Error('Failed to open IndexedDB metadata store.'));
  });
}

async function idbGet<T>(key: string): Promise<T | null> {
  if (typeof indexedDB === 'undefined') return null;
  const db = await openMetaDb();
  return new Promise((resolve, reject) => {
    const tx = db.transaction(IDB_STORE, 'readonly');
    const req = tx.objectStore(IDB_STORE).get(key);
    req.onsuccess = () => resolve((req.result as T | undefined) ?? null);
    req.onerror = () => reject(req.error ?? new Error(`Failed to read key "${key}" from IndexedDB.`));
    tx.oncomplete = () => db.close();
  });
}

async function idbSet(key: string, value: unknown): Promise<void> {
  if (typeof indexedDB === 'undefined') return;
  const db = await openMetaDb();
  return new Promise((resolve, reject) => {
    const tx = db.transaction(IDB_STORE, 'readwrite');
    tx.objectStore(IDB_STORE).put(value, key);
    tx.oncomplete = () => {
      db.close();
      resolve();
    };
    tx.onerror = () => {
      db.close();
      reject(tx.error ?? new Error(`Failed to save key "${key}" to IndexedDB.`));
    };
  });
}

async function idbDelete(key: string): Promise<void> {
  if (typeof indexedDB === 'undefined') return;
  const db = await openMetaDb();
  return new Promise((resolve, reject) => {
    const tx = db.transaction(IDB_STORE, 'readwrite');
    tx.objectStore(IDB_STORE).delete(key);
    tx.oncomplete = () => {
      db.close();
      resolve();
    };
    tx.onerror = () => {
      db.close();
      reject(tx.error ?? new Error(`Failed to delete key "${key}" from IndexedDB.`));
    };
  });
}

export async function getStoredModelMeta(): Promise<StoredModelMeta> {
  const saved = await idbGet<StoredModelMeta>(IDB_META_KEY);
  if (!saved) return { ...DEFAULT_MODEL_META };
  return saved;
}

export async function setStoredModelMeta(meta: StoredModelMeta): Promise<void> {
  await idbSet(IDB_META_KEY, meta);
}

export async function getLinkedDirectoryHandle(): Promise<FileSystemDirectoryHandle | null> {
  return idbGet<FileSystemDirectoryHandle>(IDB_DIR_HANDLE_KEY);
}

export async function clearLinkedDirectoryHandle(): Promise<void> {
  await idbDelete(IDB_DIR_HANDLE_KEY);
}

async function getOpfsRoot(): Promise<FileSystemDirectoryHandle> {
  if (typeof navigator === 'undefined' || !navigator.storage?.getDirectory) {
    throw new Error('Browser Origin Private File System (OPFS) is unavailable in this context.');
  }
  if (typeof navigator.storage.persist === 'function') {
    void navigator.storage.persist().catch(() => undefined);
  }
  return navigator.storage.getDirectory();
}

async function navigateDirectory(
  base: FileSystemDirectoryHandle,
  segments: readonly string[],
  create: boolean,
): Promise<FileSystemDirectoryHandle | null> {
  let curr = base;
  for (const seg of segments) {
    try {
      curr = await curr.getDirectoryHandle(seg, { create });
    } catch {
      return null;
    }
  }
  return curr;
}

async function readOpfsFileHandle(
  root: FileSystemDirectoryHandle,
  repoId: string,
  relativePath: string,
): Promise<FileSystemFileHandle | null> {
  const fullParts = [OPFS_MODELS_ROOT, ...repoId.split('/'), ...relativePath.split('/')];
  const fileName = fullParts.pop();
  if (!fileName) return null;
  const dir = await navigateDirectory(root, fullParts, false);
  if (!dir) return null;
  try {
    return await dir.getFileHandle(fileName, { create: false });
  } catch {
    return null;
  }
}

async function getWritableOpfsFileHandle(
  root: FileSystemDirectoryHandle,
  repoId: string,
  relativePath: string,
): Promise<FileSystemFileHandle> {
  const fullParts = [OPFS_MODELS_ROOT, ...repoId.split('/'), ...relativePath.split('/')];
  const fileName = fullParts.pop();
  if (!fileName) {
    throw new Error(`Invalid model path "${repoId}/${relativePath}".`);
  }
  const dir = await navigateDirectory(root, fullParts, true);
  if (!dir) {
    throw new Error(`Failed to create OPFS directory for "${repoId}/${relativePath}".`);
  }
  return dir.getFileHandle(fileName, { create: true });
}

export async function readStoredModelFile(
  repoId: string,
  relativePath: string,
): Promise<File | null> {
  const root = await getOpfsRoot();
  const handle = await readOpfsFileHandle(root, repoId, relativePath);
  if (!handle) return null;
  return handle.getFile();
}

function isFileSizeAcceptable(relativePath: string, actualBytes: number, expectedBytes: number): boolean {
  if (actualBytes <= 0) return false;
  if (relativePath.endsWith('.onnx')) {
    return actualBytes === expectedBytes;
  }
  // Small JSON/vocab files must match exact byte size or be valid non-empty metadata.
  return actualBytes === expectedBytes || (actualBytes >= 100 && actualBytes <= expectedBytes * 4);
}

export async function inspectStoredModel(spec: BrowserModelSpec): Promise<StoredModelInspection> {
  const root = await getOpfsRoot();
  const missingFiles: string[] = [];
  const mismatchedFiles: string[] = [];
  let downloadedBytes = 0;

  for (const fileEntry of spec.files) {
    const handle = await readOpfsFileHandle(root, spec.repoId, fileEntry.relativePath);
    if (!handle) {
      missingFiles.push(fileEntry.relativePath);
      continue;
    }
    const file = await handle.getFile();
    downloadedBytes += Math.min(file.size, fileEntry.expectedBytes);
    if (!isFileSizeAcceptable(fileEntry.relativePath, file.size, fileEntry.expectedBytes)) {
      mismatchedFiles.push(
        `${fileEntry.relativePath} (got ${file.size} bytes, expected ${fileEntry.expectedBytes})`,
      );
    }
  }

  return {
    spec,
    complete: missingFiles.length === 0 && mismatchedFiles.length === 0,
    downloadedBytes,
    missingFiles,
    mismatchedFiles,
  };
}

export async function inspectAllStoredModels(): Promise<{
  text: StoredModelInspection;
  vision: StoredModelInspection;
}> {
  const [text, vision] = await Promise.all([
    inspectStoredModel(BROWSER_TEXT_MODEL_SPEC),
    inspectStoredModel(BROWSER_VISION_MODEL_SPEC),
  ]);
  return { text, vision };
}

export async function clearAllStoredModels(): Promise<void> {
  const root = await getOpfsRoot();
  try {
    await root.removeEntry(OPFS_MODELS_ROOT, { recursive: true });
  } catch {
    // Already empty.
  }
  await clearLinkedDirectoryHandle();
  await setStoredModelMeta({ ...DEFAULT_MODEL_META });
}

export async function downloadModelSpecToOpfs(
  spec: BrowserModelSpec,
  onProgress?: (event: ModelTransferProgress) => void,
  signal?: AbortSignal,
): Promise<void> {
  const root = await getOpfsRoot();
  let completedBytes = 0;

  for (const fileEntry of spec.files) {
    const existing = await readOpfsFileHandle(root, spec.repoId, fileEntry.relativePath);
    if (existing) {
      const existingFile = await existing.getFile();
      if (isFileSizeAcceptable(fileEntry.relativePath, existingFile.size, fileEntry.expectedBytes)) {
        completedBytes += fileEntry.expectedBytes;
        onProgress?.({
          modelId: spec.id,
          file: fileEntry.relativePath,
          downloadedBytes: completedBytes,
          expectedBytes: spec.totalExpectedBytes,
        });
        continue;
      }
    }

    const url = getHuggingFaceResolveUrl(spec.repoId, fileEntry.relativePath);
    const response = await fetch(url, {
      redirect: 'follow',
      signal,
      headers: { Accept: 'application/octet-stream, application/json, text/plain, */*' },
    });

    if (!response.ok || !response.body) {
      throw new Error(
        `Failed to download ${spec.repoId}/${fileEntry.relativePath} (HTTP ${response.status}).`,
      );
    }

    const contentType = response.headers.get('content-type') ?? '';
    if (contentType.includes('text/html')) {
      throw new Error(
        `Unexpected HTML response when downloading ${spec.repoId}/${fileEntry.relativePath}.`,
      );
    }

    const targetHandle = await getWritableOpfsFileHandle(root, spec.repoId, fileEntry.relativePath);
    const writable = await targetHandle.createWritable();
    const reader = response.body.getReader();
    let writtenThisFile = 0;

    try {
      while (true) {
        if (signal?.aborted) {
          throw new Error('Model download canceled.');
        }
        const { done, value } = await reader.read();
        if (done) break;
        if (value && value.byteLength > 0) {
          await writable.write(value);
          writtenThisFile += value.byteLength;
          onProgress?.({
            modelId: spec.id,
            file: fileEntry.relativePath,
            downloadedBytes: Math.min(spec.totalExpectedBytes, completedBytes + writtenThisFile),
            expectedBytes: spec.totalExpectedBytes,
          });
        }
      }
      await writable.close();
    } catch (err) {
      await writable.abort().catch(() => undefined);
      throw err;
    }

    if (!isFileSizeAcceptable(fileEntry.relativePath, writtenThisFile, fileEntry.expectedBytes)) {
      throw new Error(
        `Downloaded file ${fileEntry.relativePath} size mismatch (got ${writtenThisFile} bytes, expected ${fileEntry.expectedBytes}).`,
      );
    }

    completedBytes += fileEntry.expectedBytes;
    onProgress?.({
      modelId: spec.id,
      file: fileEntry.relativePath,
      downloadedBytes: completedBytes,
      expectedBytes: spec.totalExpectedBytes,
    });
  }
}

export async function downloadAllModelsToOpfs(
  onProgress?: (event: ModelTransferProgress) => void,
  signal?: AbortSignal,
): Promise<void> {
  for (const spec of ALL_BROWSER_MODEL_SPECS) {
    await downloadModelSpecToOpfs(spec, onProgress, signal);
  }
  await clearLinkedDirectoryHandle();
  await setStoredModelMeta({
    source: 'download',
    sourceLabel: 'Extension storage',
    updatedAt: new Date().toISOString(),
  });
}

async function resolveFileFromDirectory(
  dirHandle: FileSystemDirectoryHandle,
  segments: readonly string[],
): Promise<File | null> {
  if (segments.length === 0) return null;
  const dirParts = segments.slice(0, -1);
  const fileName = segments[segments.length - 1]!;
  const subDir = await navigateDirectory(dirHandle, dirParts, false);
  if (!subDir) return null;
  try {
    const fileHandle = await subDir.getFileHandle(fileName, { create: false });
    return await fileHandle.getFile();
  } catch {
    return null;
  }
}

async function writeBlobToOpfs(
  root: FileSystemDirectoryHandle,
  repoId: string,
  relativePath: string,
  blob: Blob,
): Promise<void> {
  const handle = await getWritableOpfsFileHandle(root, repoId, relativePath);
  const writable = await handle.createWritable();
  try {
    await writable.write(blob);
    await writable.close();
  } catch (err) {
    await writable.abort().catch(() => undefined);
    throw err;
  }
}

export interface DirectoryFileLookup {
  getFile(segments: readonly string[]): Promise<File | Blob | null>;
}

/**
 * Pure directory-layout resolver shared by File System Access API (`showDirectoryPicker`)
 * and `<input type="file" webkitdirectory>` fallback — also unit-testable in Node.
 */
export async function locateModelFilesInSource(
  spec: BrowserModelSpec,
  source: DirectoryFileLookup,
): Promise<
  | { found: true; files: { relativePath: string; expectedBytes: number; blob: Blob }[] }
  | { found: false; missingFiles: string[] }
> {
  let bestMissing: string[] = spec.files.map((f) => f.relativePath);

  for (const prefix of getModelCandidatePrefixes(spec)) {
    const matched: { relativePath: string; expectedBytes: number; blob: Blob }[] = [];
    const missing: string[] = [];

    for (const fileEntry of spec.files) {
      const fullSegments = [...prefix, ...fileEntry.relativePath.split('/')];
      const blob = await source.getFile(fullSegments);
      if (!blob) {
        missing.push(fileEntry.relativePath);
        continue;
      }
      if (!isFileSizeAcceptable(fileEntry.relativePath, blob.size, fileEntry.expectedBytes)) {
        missing.push(
          `${fileEntry.relativePath} (size ${blob.size} != ${fileEntry.expectedBytes})`,
        );
        continue;
      }
      matched.push({
        relativePath: fileEntry.relativePath,
        expectedBytes: fileEntry.expectedBytes,
        blob,
      });
    }

    if (missing.length === 0) {
      return { found: true, files: matched };
    }
    if (missing.length < bestMissing.length) {
      bestMissing = missing;
    }
  }

  return { found: false, missingFiles: bestMissing };
}

export async function importModelsFromDirectoryHandle(
  dirHandle: FileSystemDirectoryHandle,
  onProgress?: (event: ModelTransferProgress) => void,
): Promise<FolderImportResult> {
  const lookup: DirectoryFileLookup = {
    getFile: (segments) => resolveFileFromDirectory(dirHandle, segments),
  };

  const root = await getOpfsRoot();
  const importedModels: ('text' | 'vision')[] = [];
  const missingModels: { id: 'text' | 'vision'; missingFiles: string[] }[] = [];

  for (const spec of ALL_BROWSER_MODEL_SPECS) {
    const located = await locateModelFilesInSource(spec, lookup);
    if (!located.found) {
      missingModels.push({ id: spec.id, missingFiles: located.missingFiles });
      continue;
    }

    let copied = 0;
    for (const item of located.files) {
      await writeBlobToOpfs(root, spec.repoId, item.relativePath, item.blob);
      copied += item.expectedBytes;
      onProgress?.({
        modelId: spec.id,
        file: item.relativePath,
        downloadedBytes: copied,
        expectedBytes: spec.totalExpectedBytes,
      });
    }
    importedModels.push(spec.id);
  }

  if (importedModels.length === 0) {
    const detail = missingModels
      .map((m) => `${m.id}: missing ${m.missingFiles.slice(0, 3).join(', ')}`)
      .join(' | ');
    throw new Error(
      `No complete Scam Shield models found in "${dirHandle.name}". Select the folder containing "onnx-community/..." (for example ~/.scam-shield/models). (${detail})`,
    );
  }

  await idbSet(IDB_DIR_HANDLE_KEY, dirHandle);
  await setStoredModelMeta({
    source: 'local_folder',
    sourceLabel: dirHandle.name,
    updatedAt: new Date().toISOString(),
  });

  return {
    folderName: dirHandle.name,
    importedModels,
    missingModels,
  };
}

export async function importModelsFromFileList(
  fileList: FileList | readonly File[],
  onProgress?: (event: ModelTransferProgress) => void,
): Promise<FolderImportResult> {
  const files = Array.from(fileList);
  if (files.length === 0) {
    throw new Error('No files selected.');
  }

  const firstRel = files[0]?.webkitRelativePath ?? '';
  const folderName = firstRel.includes('/') ? firstRel.split('/')[0]! : 'selected folder';

  const byRelPath = new Map<string, File>();
  for (const file of files) {
    const rawRel = file.webkitRelativePath || file.name;
    const normalized = rawRel.replace(/\\/g, '/');
    const parts = normalized.split('/');
    // Strip the top-level picked directory name so paths align with DirectoryHandle lookup.
    const stripped = parts.length > 1 ? parts.slice(1).join('/') : normalized;
    byRelPath.set(stripped, file);
  }

  const lookup: DirectoryFileLookup = {
    async getFile(segments) {
      return byRelPath.get(segments.join('/')) ?? null;
    },
  };

  const root = await getOpfsRoot();
  const importedModels: ('text' | 'vision')[] = [];
  const missingModels: { id: 'text' | 'vision'; missingFiles: string[] }[] = [];

  for (const spec of ALL_BROWSER_MODEL_SPECS) {
    const located = await locateModelFilesInSource(spec, lookup);
    if (!located.found) {
      missingModels.push({ id: spec.id, missingFiles: located.missingFiles });
      continue;
    }

    let copied = 0;
    for (const item of located.files) {
      await writeBlobToOpfs(root, spec.repoId, item.relativePath, item.blob);
      copied += item.expectedBytes;
      onProgress?.({
        modelId: spec.id,
        file: item.relativePath,
        downloadedBytes: copied,
        expectedBytes: spec.totalExpectedBytes,
      });
    }
    importedModels.push(spec.id);
  }

  if (importedModels.length === 0) {
    const detail = missingModels
      .map((m) => `${m.id}: missing ${m.missingFiles.slice(0, 3).join(', ')}`)
      .join(' | ');
    throw new Error(
      `No complete Scam Shield models found in "${folderName}". Select the folder containing "onnx-community/..." (for example ~/.scam-shield/models). (${detail})`,
    );
  }

  await clearLinkedDirectoryHandle();
  await setStoredModelMeta({
    source: 'local_folder',
    sourceLabel: folderName,
    updatedAt: new Date().toISOString(),
  });

  return {
    folderName,
    importedModels,
    missingModels,
  };
}
