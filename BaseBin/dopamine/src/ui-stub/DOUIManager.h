//
//  DOUIManager.h
//  Dopamine
//
//  Created by tomt000 on 24/01/2024.
//

#import <Foundation/Foundation.h>

NS_ASSUME_NONNULL_BEGIN

@interface DOUIManager : NSObject
{
}
@property (nonatomic, readonly) NSString *bootlogoPath;
// Mirrors the app's DOUIManager: DOJailbreaker.m is compiled into this stub
// binary too, so the property has to exist here as well.
@property (nonatomic) BOOL showExploitLogs;

+ (instancetype)sharedInstance;

- (void)sendLog:(NSString*)log debug:(BOOL)debug update:(BOOL)update;
- (void)sendLog:(NSString*)log debug:(BOOL)debug;

- (NSArray *)enabledPackageManagers;
- (id)renderBootLogo;

@end

NSString *DOLocalizedString(NSString *string);

NS_ASSUME_NONNULL_END
