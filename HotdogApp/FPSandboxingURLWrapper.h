#import <Foundation/Foundation.h>

NS_ASSUME_NONNULL_BEGIN

/// siriactionsd 通过 XPC 返回的 FPSandboxingURLWrapper 的本地 stub。
/// 与真实类同名同字段（NSSecureCoding），解码时自动消费沙箱扩展令牌。
@interface FPSandboxingURLWrapper : NSObject <NSSecureCoding>

@property (nonatomic, readonly, nullable) NSURL *url;

- (BOOL)startAccessingSecurityScopedResource;
- (void)stopAccessingSecurityScopedResource;

@end

NS_ASSUME_NONNULL_END
