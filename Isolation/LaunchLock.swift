import Foundation
import Darwin

// Opt-in, file-specific launch lock. No scanning or changing unselected files.
enum LaunchLock {
  private static let attribute = "local.claudeclash.launchlock.v1"

  static func resolve(_ selection: URL) throws -> URL {
    if selection.pathExtension.lowercased() == "app" {
      #if LAUNCH_FIXTURE
      let requiredID = "local.claudeclash.lockfixture"
      #else
      let requiredID = "com.anthropic.claudefordesktop"
      #endif
      guard let app = Bundle(url: selection),
        app.bundleIdentifier?.lowercased() == requiredID,
        let executable = app.executableURL,
        executable.resolvingSymlinksInPath().deletingLastPathComponent().path ==
          selection.resolvingSymlinksInPath().appendingPathComponent("Contents/MacOS").path,
        executable.deletingLastPathComponent().standardizedFileURL.path ==
          selection.appendingPathComponent("Contents/MacOS").standardizedFileURL.path
      else { throw Failure("请选择 Claude 桌面应用或 Claude 原生可执行文件") }
      return executable
    }
    let path = selection.standardizedFileURL.path
    guard selection.lastPathComponent == "claude" ||
      (selection.deletingLastPathComponent().path ==
        FileManager.default.homeDirectoryForCurrentUser.appendingPathComponent(".local/share/claude/versions").path
       && !selection.lastPathComponent.isEmpty)
    else { throw Failure("仅支持明确选择的 Claude 原生程序") }
    return URL(fileURLWithPath: path)
  }

  static func apply(_ selection: URL, lock: Bool) throws {
    let file = try resolve(selection)
    let fd = open(file.path, O_RDONLY | O_NOFOLLOW | O_CLOEXEC | O_NONBLOCK)
    guard fd >= 0 else { throw Failure("无法打开文件，请选择原文件，不能使用软链接") }
    defer { close(fd) }
    var st = stat()
    var magic: UInt32 = 0
    guard flock(fd, LOCK_EX | LOCK_NB) == 0, fstat(fd, &st) == 0,
      st.st_mode & S_IFMT == S_IFREG, st.st_uid == getuid(), st.st_nlink == 1,
      st.st_mode & 0o7000 == 0, pread(fd, &magic, 4, 0) == 4,
      [UInt32(0xfeedfacf), 0xbebafeca, 0xbfbafeca].contains(magic)
    else { throw Failure("仅支持当前用户拥有且没有硬链接的原生程序，不处理脚本") }
    let mode = st.st_mode & 0o777
    let id = "\(st.st_dev):\(st.st_ino):"
    if lock {
      try require(mode & 0o111 != 0, "文件已经没有执行权限")
      let record = Array((id + String(mode)).utf8)
      let result = record.withUnsafeBytes {
        fsetxattr(fd, attribute, $0.baseAddress, $0.count, 0, XATTR_CREATE)
      }
      try require(result == 0, "无法保存原权限，未修改文件")
      if fchmod(fd, mode & ~0o111) != 0 {
        _ = fremovexattr(fd, attribute, 0)
        throw Failure("无法移除执行权限")
      }
      try require(fstat(fd, &st) == 0 && st.st_mode & 0o111 == 0 && access(file.path, X_OK) != 0,
                  "权限已修改，但未确认锁定，请检查文件权限")
    } else {
      var bytes = [UInt8](repeating: 0, count: 100)
      let n = fgetxattr(fd, attribute, &bytes, bytes.count, 0, 0)
      guard n > 0, let saved = String(bytes: bytes.prefix(n), encoding: .utf8),
        saved.hasPrefix(id), let original = UInt16(saved.dropFirst(id.count)),
        original <= 0o777, original & 0o111 != 0,
        mode == original & ~0o111 || mode == original
      else { throw Failure("未找到本文件的原始权限或文件已改变，拒绝恢复") }
      try require(fchmod(fd, original) == 0, "恢复权限失败")
      try require(fremovexattr(fd, attribute, 0) == 0, "执行权限已恢复，但记录未清除")
    }
  }
}
