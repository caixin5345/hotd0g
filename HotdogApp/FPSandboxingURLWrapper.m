#import "FPSandboxingURLWrapper.h"
#include <string.h>

extern long long sandbox_extension_consume(const char *token);
extern int sandbox_extension_release(long long handle);

@interface FPSandboxingURLWrapper () {
    NSURL *_url;
    NSData *_scope;
    NSData *_promiseScope;
    NSData *_scopeExtension;
    NSData *_parentScopeExtension;
    long long _handle;
}
@end

@implementation FPSandboxingURLWrapper

+ (BOOL)supportsSecureCoding {
    return YES;
}

- (id)decode:(NSCoder *)coder key:(NSString *)key class:(Class)cls {
    @try {
        return [coder decodeObjectOfClass:cls forKey:key];
    } @catch (NSException *e) {
        return nil;
    }
}

- (instancetype)initWithCoder:(NSCoder *)coder {
    if ((self = [super init])) {
        _url = [self decode:coder key:@"url" class:NSURL.class];
        if (!_url) _url = [self decode:coder key:@"_url" class:NSURL.class];
        _scope = [self decode:coder key:@"scope" class:NSData.class];
        _promiseScope = [self decode:coder key:@"promiseScope" class:NSData.class];
        _scopeExtension = [self decode:coder key:@"scopeExtension" class:NSData.class];
        _parentScopeExtension = [self decode:coder key:@"parentScopeExtension" class:NSData.class];
    }
    return self;
}

- (void)encodeWithCoder:(NSCoder *)coder {
    // 本地 stub 不需要编码
}

- (NSURL *)url {
    return _url;
}

- (BOOL)startAccessingSecurityScopedResource {
    NSData *token = _scope ?: (_promiseScope ?: (_scopeExtension ?: _parentScopeExtension));
    if (!token || token.length == 0) return NO;
    const char *bytes = (const char *)token.bytes;
    if (memchr(bytes, 0, token.length) == NULL) return NO; // 令牌必须 NUL 结尾
    _handle = sandbox_extension_consume(bytes);
    return _handle > 0;
}

- (void)stopAccessingSecurityScopedResource {
    if (_handle > 0) {
        sandbox_extension_release(_handle);
        _handle = 0;
    }
}

@end
