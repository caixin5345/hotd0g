#import <Foundation/Foundation.h>

NS_ASSUME_NONNULL_BEGIN

@interface HotdogCore : NSObject

@property (nonatomic, copy, nullable) void (^logSink)(NSString *line);

+ (instancetype)shared;

- (BOOL)hasSeededBlob;

/// 用文件选择器返回的 URL（iCloud Drive / 我的 iPhone 中的文件）生成种子书签，
/// 提取其中的 fp:/ blob（HMAC 不被校验，但结构上保留一个真实 blob 最稳）。
- (void)seedBlobWithURL:(NSURL *)url completion:(void (^)(BOOL ok, NSString *msg))completion;

/// 主流程：fsgetpath 查 inode（或手动传入）→ 伪造 fp 标识 →
/// siriactionsd resolveBookmarkData → 消费沙箱扩展 → 删除 /private/var/mobile/Library/Accounts。
- (void)runDeleteWithManualInode:(NSString *)manualInode completion:(void (^)(BOOL ok, NSString *msg))completion;

- (void)log:(NSString *)line;

@end

NS_ASSUME_NONNULL_END
