from cert_bypass import CertBypass
from device import Device
from stage import PayloadStage, PatchStage
from patch_utils import MatchMode


DEVICES = [
    Device(
        'Pacman',
        'Nothing Phone 2a',
        {
            # Ideally, we'd make room in the 'lk' partition for the payload, but for the sake
            # of this demonstration, we take advantage of the fact that the BSP for this phone     
            # includes a lot of eMMC-related code that isn’t actually used, since this device 
            # uses UFS instead.                                                               
            #                                                                                 
            # Technically, these stages are not required by the exploit. They simply show    
            # that we can execute arbitrary code within the LK image, which is way cooler    
            # than just applying patches.                                                    
            #                                                                                 
            # The first address is the virtual base address where the stage payload is       
            # injected. The second address is the address of the `bl` call that we override  
            # to jump to the payload instead (called pivot by me, which is probably wrong).
            #'stage1': PayloadStage(
            #    'stage1',
            #    0xFFFF000050F6F0A8,  # emmc_init()
            #    0xFFFF000050F05DA4,  # platform_init()
            #    description='Pre-platform initialization stage',
            #),
            #'stage2': PayloadStage(
            #    'stage2',
            #    0xFFFF000050F6AE98, # msdc_tune_cmdrsp()
            #    0xFFFF000050F0E088, # bl notify_enter_fastboot()
            #    description='Pre-fastboot initialization stage',
            #),
            #'stage3': PayloadStage(
            #    'stage3',
            #    0xFFFF000050F6C168, # msdc_config_bus()
            #    0xFFFF000050F0E0A4, # bl dprintf("%s:%d: Notify boot linux.\n")
            #    description='Linux initialization stage',
            #),

            # This is what makes it possible for this exploit to work. Long
            # story short, an LK image has various partitions inside it,
            # which each have a specific purpose and get loaded at a specific
            # address. The order matters, and each partition verifies the next
            # one before loading it.
            #
            # From my analysis, the boot chain of this device is as follows:
            # 1. BootROM (SoC)
            # 2. Preloader
            # 3. bl2_ext (LK)
            # 4. TEE
            # 5. GenieZone (GZ)
            # 6. lk or aee (LK)
            # 7. Linux kernel (boot)
            # 8. ...
            #
            # BootROM is the first stage and is not modifiable (it's masked ROM) and
            # it ALWAYS verifies and loads the Preloader against the fused root key. 
            # Then, under normal circumstances, the Preloader verifies and loads bl2_ext, 
            # which is the first partition of 'lk' to get verified and loaded. Then
            # bl2_ext takes control of the boot process and verifies and loads
            # the next partitions: TEE, GZ, LK, and so on.
            #
            # HOWEVER, this is not the case when seccfg is unlocked. When this
            # happens, the Preloader DOES NOT verify bl2_ext even though bl2_ext
            # itself still verifies the subsequent partitions. This means that one
            # can arbitrarily modify bl2_ext so it does not verify the next
            # partitions, which would lead to a full takeover of the secure boot chain.
            'sec_get_vfy_policy': PatchStage(
                'sec_get_vfy_policy',
                pattern='00 01 00 b4 fd 7b bf a9',
                replacement='00 00 80 52 c0 03 5f d6',
                # This is because every partition inside the LK image has its own function
                # that is called to verify the next partition. We take advantage of the fact
                # that the signature of the function is always the same, so we can apply the
                # patch to all of them at once.
                match_mode=MatchMode.ALL,
                description='Don\'t enforce secure boot policy',
            ),

            # Since at this point we have full control over the boot chain, we can
            # easily patch the lk partition, which is the one that takes care of
            # setting up the boot state of the device, which is then used by Android
            # to determine whether the device is locked or unlocked.
            #
            # The goal here is to spoof the boot state to always be set to green and
            # thus trick TEE and Android into thinking that the device hasn't been
            # tampered with so we can pass STRONG, DEVICE and BASIC Play Store Integrity
            # checks.
            #
            # Most likely the first two patches are not needed, but it's better to be safe
            # than sorry.
            'force_green_state': PatchStage(
                'force_green_state',
                pattern='c8 03 00 90 00 21 01 b9 c0 03 5f d6',
                replacement='c8 03 00 90 1f 21 01 b9 c0 03 5f d6',
                match_mode=MatchMode.ALL,
                description='Force boot state to always be set to green',
            ),
            'bypass_security_control': PatchStage(
                'bypass_security_control',
                pattern='a9 74 01 94 20 01 00 36',
                replacement='a9 74 01 94 1f 20 03 d5',
                match_mode=MatchMode.ALL,
                description='Skip security error branch - always execute commands',
            ),
            'spoof_sboot_state': PatchStage(
                'spoof_get_sboot_state',
                pattern='fd 7b be a9 f3 0b 00 f9 fd 03 00 91 f3 03 00 aa 20 00 80 52',
                replacement='48 44 00 52 08 00 00 b9 00 00 80 52 c0 03 5f d6 1f 20 03 d5',
                match_mode=MatchMode.ALL,
                description='Force sboot state to always be ATTR_SBOOT_ONLY_ENABLE_ON_SCHIP',
            ),
            'spoof_lock_state': PatchStage(
                'spoof_lock_state',
                pattern='20 02 00 b4 fd 7b be a9 f3 0b 00 f9 fd 03 00 91',
                replacement='88 00 80 52 08 00 00 b9 00 00 80 52 c0 03 5f d6',
                match_mode=MatchMode.ALL,
                description='Force lock state to always be LKS_LOCK',
            ),
        },
    ),
    Device(
        'PacmanPro',
        'Nothing Phone 2a Plus',
        {
            'sec_get_vfy_policy': PatchStage(
                'sec_get_vfy_policy',
                pattern='00 01 00 b4 fd 7b bf a9',
                replacement='00 00 80 52 c0 03 5f d6',
                match_mode=MatchMode.ALL,
                description='Don\'t enforce secure boot policy',
            ),
            'force_green_state': PatchStage(
                'force_green_state',
                pattern='c8 03 00 b0 00 21 01 b9 c0 03 5f d6',
                replacement='c8 03 00 b0 1f 21 01 b9 c0 03 5f d6',
                match_mode=MatchMode.ALL,
                description='Force boot state to always be set to green',
            ),
            'bypass_security_control': PatchStage(
                'bypass_security_control',
                pattern='0b 75 01 94 20 01 00 36',
                replacement='0b 75 01 94 1f 20 03 d5',
                match_mode=MatchMode.ALL,
                description='Skip security error branch - always execute commands',
            ),
            'spoof_sboot_state': PatchStage(
                'spoof_get_sboot_state',
                pattern='fd 7b be a9 f3 0b 00 f9 fd 03 00 91 f3 03 00 aa 20 00 80 52',
                replacement='48 44 00 52 08 00 00 b9 00 00 80 52 c0 03 5f d6 1f 20 03 d5',
                match_mode=MatchMode.ALL,
                description='Force sboot state to always be ATTR_SBOOT_ONLY_ENABLE_ON_SCHIP',
            ),
            'spoof_lock_state': PatchStage(
                'spoof_lock_state',
                pattern='20 02 00 b4 fd 7b be a9 f3 0b 00 f9 fd 03 00 91',
                replacement='88 00 80 52 08 00 00 b9 00 00 80 52 c0 03 5f d6',
                match_mode=MatchMode.ALL,
                description='Force lock state to always be LKS_LOCK',
            )
        },
    ),
    Device(
        'Tetris',
        'CMF Phone 1',
        {
            'sec_get_vfy_policy': PatchStage(
                'sec_get_vfy_policy',
                pattern='00 01 00 b4 fd 7b bf a9',
                replacement='00 00 80 52 c0 03 5f d6',
                partition='lk',
                match_mode=MatchMode.ALL,
                description='Don\'t enforce secure boot policy',
            ),
            'bypass_security_control': PatchStage(
                'bypass_security_control',
                pattern='88 17 40 b9 08 02 00 34',
                replacement='88 17 40 b9 1f 20 03 d5',
                partition='lk',
                match_mode=MatchMode.ALL,
                description='Skip security error branch - always execute commands',
            ),
            'bypass_lock_control': PatchStage(
                'bypass_lock_control',
                pattern='20 01 00 36 88 13 40 b9',
                replacement='1f 20 03 d5 88 13 40 b9',
                partition='lk',
                match_mode=MatchMode.ALL,
                description='Skip lock error branch - always execute commands',
            ),
            'spoof_sboot_state': PatchStage(
                'spoof_get_sboot_state',
                pattern='fd 7b be a9 f3 0b 00 f9 fd 03 00 91 f3 03 00 aa 20 00 80 52',
                replacement='48 44 00 52 08 00 00 b9 00 00 80 52 c0 03 5f d6 1f 20 03 d5',
                partition='lk',
                match_mode=MatchMode.ALL,
                description='Force sboot state to always be ATTR_SBOOT_ONLY_ENABLE_ON_SCHIP',
            ),
            'spoof_lock_state': PatchStage(
                'spoof_lock_state',
                pattern='20 02 00 b4 fd 7b be a9 f3 0b 00 f9 fd 03 00 91',
                replacement='88 00 80 52 08 00 00 b9 00 00 80 52 c0 03 5f d6',
                partition='lk',
                match_mode=MatchMode.ALL,
                description='Force lock state to always be LKS_LOCK',
            ),
            'force_green_state': PatchStage(
                'force_green_state',
                pattern='88 09 00 f0 00 51 08 b9 c0 03 5f d6',
                replacement='88 09 00 f0 1f 51 08 b9 c0 03 5f d6',
                partition='lk',
                match_mode=MatchMode.ALL,
                description='Force boot state to always be set to green',
            ),
            'avb_allow_verification_error': PatchStage(
                'avb_allow_verification_error',
                pattern='e1 07 9f 1a fa 17 9f 1a 15 05 88 1a',
                replacement='e1 07 9f 1a 3a 00 80 52 15 05 88 1a',
                match_mode=MatchMode.ALL,
                description='Force AVB_SLOT_VERIFY_FLAGS_ALLOW_VERIFICATION_ERROR',
            ),
        },
        cert_bypass=CertBypass.OVERRIDE
    ),
    Device(
        'LG8n',
        'Tecno Pova 4 Pro',
        {
            'stage1': PayloadStage(
                'stage1',
                0xFFFF000050F23D60,
                0xFFFF000050F049E0,
                description='Pre-platform initialization stage',
            ),
            'stage2': PayloadStage(
                'stage2',
                0xFFFF000050F1FCD0,
                0xFFFF000050F0CCE4,
                description='Pre-fastboot initialization stage',
            ),
            'stage3': PayloadStage(
                'stage3',
                0xFFFF000050F21020, # msdc_config_bus()
                0xFFFF000050F0CD00, # bl dprintf("%s:%d: Notify boot linux.\n")
                description='Linux initialization stage',
            ),
            'sec_get_vfy_policy': PatchStage(
                'sec_get_vfy_policy',
                pattern='00 01 00 b4 fd 7b bf a9',
                replacement='00 00 80 52 c0 03 5f d6',
                match_mode=MatchMode.ALL,
                description='Don\'t enforce secure boot policy',
            ),
            'force_green_state': PatchStage(
                'force_green_state',
                pattern='e8 02 00 b0 00 f1 0a b9 c0 03 5f d6',
                replacement='e8 02 00 b0 1f f1 0a b9 c0 03 5f d6',
                match_mode=MatchMode.ALL,
                description='Force boot state to always be set to green',
            ),
            'bypass_security_control': PatchStage(
                'bypass_security_control',
                pattern='e8 0b 40 b9 1f 0d 00 71 21 01 00 54',
                replacement='e8 0b 40 b9 1f 0d 00 71 1f 20 03 d5',
                match_mode=MatchMode.ALL,
                description='Skip security check - always execute commands',
            ),
            'spoof_sboot_state': PatchStage(
                'spoof_get_sboot_state',
                pattern='fd 7b be a9 f3 0b 00 f9 fd 03 00 91 f3 03 00 aa 20 00 80 52 c9',
                replacement='48 04 80 52 08 00 00 b9 00 00 80 52 c0 03 5f d6 1f 20 03 d5 c9',
                match_mode=MatchMode.ALL,
                description='Force sboot state to always be ATTR_SBOOT_ONLY_ENABLE_ON_SCHIP',
            ),
            'spoof_lock_state': PatchStage(
                'spoof_lock_state',
                pattern='20 02 00 b4 fd 7b be a9 f3 0b 00 f9 fd 03 00 91',
                replacement='88 00 80 52 08 00 00 b9 00 00 80 52 c0 03 5f d6',
                match_mode=MatchMode.ALL,
                description='Force lock state to always be LKS_LOCK',
            ),
            'dont_relock_seccfg': PatchStage(
                'dont_relock_seccfg',
                pattern='fd 7b be a9 f3 0b 00 f9 fd 03 00 91 f3 03 00 2a 28 00 80 52',
                replacement='00 00 80 52 c0 03 5f d6 1f 20 03 d5 1f 20 03 d5 1f 20 03 d5',
                match_mode=MatchMode.ALL,
                description='Prevent LK from relocking seccfg',
            ),
        },
    ),
    Device(
        'LH7n',
        'Tecno Pova 5',
        {
            'sec_get_vfy_policy': PatchStage(
                'sec_get_vfy_policy',
                pattern='00 01 00 b4 fd 7b bf a9',
                replacement='00 00 80 52 c0 03 5f d6',
                match_mode=MatchMode.ALL,
                description='Don\'t enforce secure boot policy',
            ),
            'force_green_state': PatchStage(
                'force_green_state',
                pattern='a8 03 00 d0 00 29 0d b9 c0 03 5f d6',
                replacement='a8 03 00 d0 1f 29 0d b9 c0 03 5f d6',
                match_mode=MatchMode.ALL,
                description='Force boot state to always be set to green',
            ),
            'bypass_security_control': PatchStage(
                'bypass_security_control',
                pattern='e8 0b 40 b9 1f 0d 00 71 21 01 00 54',
                replacement='e8 0b 40 b9 1f 0d 00 71 1f 20 03 d5',
                match_mode=MatchMode.ALL,
                description='Skip security error branch - always execute commands',
            ),
            'spoof_sboot_state': PatchStage(
                'spoof_get_sboot_state',
                pattern='fd 7b be a9 f3 0b 00 f9 fd 03 00 91 f3 03 00 aa 20 00 80 52 c9',
                replacement='48 04 80 52 08 00 00 b9 00 00 80 52 c0 03 5f d6 1f 20 03 d5 c9',
                match_mode=MatchMode.ALL,
                description='Force sboot state to always be ATTR_SBOOT_ONLY_ENABLE_ON_SCHIP',
            ),
            'spoof_lock_state': PatchStage(
                'spoof_lock_state',
                pattern='20 02 00 b4 fd 7b be a9 f3 0b 00 f9 fd 03 00 91',
                replacement='88 00 80 52 08 00 00 b9 00 00 80 52 c0 03 5f d6',
                match_mode=MatchMode.ALL,
                description='Force lock state to always be LKS_LOCK',
            ),
            'dont_relock_seccfg': PatchStage(
                'dont_relock_seccfg',
                pattern='fd 7b be a9 f3 0b 00 f9 fd 03 00 91 f3 03 00 2a 28 00 80 52',
                replacement='00 00 80 52 c0 03 5f d6 1f 20 03 d5 1f 20 03 d5 1f 20 03 d5',
                match_mode=MatchMode.ALL,
                description='Prevent LK from relocking seccfg',
            )
        },
    ),
    Device(
        'LG7n',
        'Tecno Pova 4',
        {
            'sec_get_vfy_policy': PatchStage(
                'sec_get_vfy_policy',
                pattern='00 01 00 b4 fd 7b bf a9',
                replacement='00 00 80 52 c0 03 5f d6',
                match_mode=MatchMode.ALL,
                description='Don\'t enforce secure boot policy',
            ),
            'force_green_state': PatchStage(
                'force_green_state',
                pattern='c8 02 00 f0 00 29 0a b9 c0 03 5f d6',
                replacement='c8 02 00 f0 1f 29 0a b9 c0 03 5f d6',
                match_mode=MatchMode.ALL,
                description='Force boot state to always be set to green',
            ),
            'bypass_security_control': PatchStage(
                'bypass_security_control',
                pattern='e8 0b 40 b9 1f 0d 00 71 21 01 00 54',
                replacement='e8 0b 40 b9 1f 0d 00 71 1f 20 03 d5',
                match_mode=MatchMode.ALL,
                description='Skip security check - always execute commands',
            ),
            'spoof_sboot_state': PatchStage(
                'spoof_get_sboot_state',
                pattern='fd 7b be a9 f3 0b 00 f9 fd 03 00 91 f3 03 00 aa 20 00 80 52 c9',
                replacement='48 04 80 52 08 00 00 b9 00 00 80 52 c0 03 5f d6 1f 20 03 d5 c9',
                match_mode=MatchMode.ALL,
                description='Force sboot state to always be ATTR_SBOOT_ONLY_ENABLE_ON_SCHIP',
            ),
            'spoof_lock_state': PatchStage(
                'spoof_lock_state',
                pattern='20 02 00 b4 fd 7b be a9 f3 0b 00 f9 fd 03 00 91',
                replacement='88 00 80 52 08 00 00 b9 00 00 80 52 c0 03 5f d6',
                match_mode=MatchMode.ALL,
                description='Force lock state to always be LKS_LOCK',
            ),
            'dont_relock_seccfg': PatchStage(
                'dont_relock_seccfg',
                pattern='fd 7b be a9 f3 0b 00 f9 fd 03 00 91 f3 03 00 2a 28 00 80 52',
                replacement='00 00 80 52 c0 03 5f d6 1f 20 03 d5 1f 20 03 d5 1f 20 03 d5',
                match_mode=MatchMode.ALL,
                description='Prevent LK from relocking seccfg',
            ),
        },
    ),
    Device(
        'Q25',
        'Zinwa Q25',
        {
            'stage1': PayloadStage(
                'stage1',
                0xffff000050f23670,  # unknown emmc_init() adjacent func
                0xffff000050f04a18,  # bl platform_init()
                description='Pre-platform initialization stage',
            ),
            'stage2': PayloadStage(
                'stage2',
                0xffff000050f1f690, # msdc_tune_cmdrsp()
                0xffff000050f0c858, # bl notify_enter_fastboot()
                description='Pre-fastboot initialization stage',
            ),
            'stage3': PayloadStage(
                'stage3',
                0xffff000050f209e0, # msdc_config_bus()
                0xffff000050f0c874, # bl dprintf("%s:%d: Notify boot linux.\n")
                description='Linux initialization stage',
            ),

            'sec_get_vfy_policy': PatchStage(
                'sec_get_vfy_policy',
                pattern='00 01 00 b4 fd 7b bf a9',
                replacement='00 00 80 52 c0 03 5f d6',
                match_mode=MatchMode.ALL,
                description='Don\'t enforce secure boot policy',
            ),
            'force_green_state': PatchStage(
                'force_green_state',
                pattern='a8 02 00 b0 00 c1 09 b9 c0 03 5f d6',
                replacement='a8 02 00 b0 1f c1 09 b9 c0 03 5f d6',
                match_mode=MatchMode.ALL,
                description='Force boot state to always be set to green',
            ),
            'bypass_security_control': PatchStage(
                'bypass_security_control',
                pattern='e8 0b 40 b9 1f 0d 00 71 21 01 00 54',
                replacement='e8 0b 40 b9 1f 0d 00 71 1f 20 03 d5',
                match_mode=MatchMode.ALL,
                description='Skip security check - always execute commands',
            ),
            'spoof_sboot_state': PatchStage(
                'spoof_get_sboot_state',
                pattern='fd 7b be a9 f3 0b 00 f9 fd 03 00 91 f3 03 00 aa 20 00 80 52 c9',
                replacement='48 04 80 52 08 00 00 b9 00 00 80 52 c0 03 5f d6 1f 20 03 d5 c9',
                match_mode=MatchMode.ALL,
                description='Force sboot state to always be ATTR_SBOOT_ONLY_ENABLE_ON_SCHIP',
            ),
            'spoof_lock_state': PatchStage(
                'spoof_lock_state',
                pattern='20 02 00 b4 fd 7b be a9 f3 0b 00 f9 fd 03 00 91',
                replacement='88 00 80 52 08 00 00 b9 00 00 80 52 c0 03 5f d6',
                match_mode=MatchMode.ALL,
                description='Force lock state to always be LKS_LOCK',
            ),
            'dont_relock_seccfg': PatchStage(
                'dont_relock_seccfg',
                pattern='fd 7b be a9 f3 0b 00 f9 fd 03 00 91 f3 03 00 2a 28 00 80 52',
                replacement='00 00 80 52 c0 03 5f d6 1f 20 03 d5 1f 20 03 d5 1f 20 03 d5',
                match_mode=MatchMode.ALL,
                description='Prevent LK from relocking seccfg',
            ),
        },
    ),
    Device(
        'peridotl',
        'Lenovo IdeaTab Pro / Xiaoxin Pad Pro 12.7',
        {
            'sec_get_vfy_policy': PatchStage(
                'sec_get_vfy_policy',
                pattern='00 01 00 b4 fd 7b bf a9',
                replacement='00 00 80 52 c0 03 5f d6',
                match_mode=MatchMode.ALL,
                description='Don\'t enforce secure boot policy',
            ),
            'force_green_state': PatchStage(
                'force_green_state',
                pattern='c8 04 00 90 00 f9 03 b9 c0 03 5f d6',
                replacement='c8 04 00 90 1f f9 03 b9 c0 03 5f d6',
                match_mode=MatchMode.ALL,
                description='Force boot state to always be set to green',
            ),
            'bypass_security_control': PatchStage(
                'bypass_security_control',
                pattern='88 17 40 b9 c8 01 00 34',
                replacement='88 17 40 b9 1f 20 03 d5',
                match_mode=MatchMode.ALL,
                description='Skip security error branch - always execute commands',
            ),
            'bypass_lock_control': PatchStage(
                'bypass_lock_control',
                pattern='1f 0d 00 71 21 01 00 54',
                replacement='1f 0d 00 71 1f 20 03 d5',
                match_mode=MatchMode.ALL,
                description='Skip lock error branch - always execute commands',
            ),
            'spoof_sboot_state': PatchStage(
                'spoof_get_sboot_state',
                pattern='fd 7b be a9 f3 0b 00 f9 fd 03 00 91 f3 03 00 aa 20 00 80 52',
                replacement='48 04 80 52 08 00 00 b9 00 00 80 52 c0 03 5f d6 1f 20 03 d5',
                match_mode=MatchMode.ALL,
                description='Force sboot state to always be ATTR_SBOOT_ONLY_ENABLE_ON_SCHIP',
            ),
            'spoof_lock_state': PatchStage(
                'spoof_lock_state',
                pattern='20 02 00 b4 fd 7b be a9 f3 0b 00 f9 fd 03 00 91',
                replacement='88 00 80 52 08 00 00 b9 00 00 80 52 c0 03 5f d6',
                match_mode=MatchMode.ALL,
                description='Force lock state to always be LKS_LOCK',
            ),
            'bypass_region_check': PatchStage(
                'bypass_region_check',
                pattern='ff 03 01 d1 fd 7b 01 a9 f5 13 00 f9 f4 4f 03 a9 fd 43 00 91 f3 03 00 aa bf c3 1f b8',
                replacement='00 00 80 52 c0 03 5f d6 f5 13 00 f9 f4 4f 03 a9 fd 43 00 91 f3 03 00 aa bf c3 1f b8',
                match_mode=MatchMode.ALL,
                description='Skip region check - allow crossflashing',
            ),
            'avb_allow_verification_error': PatchStage(
                'avb_allow_verification_error',
                pattern='e1 07 9f 1a fa 17 9f 1a 15 05 88 1a',
                replacement='e1 07 9f 1a 3a 00 80 52 15 05 88 1a',
                match_mode=MatchMode.ALL,
                description='Force AVB_SLOT_VERIFY_FLAGS_ALLOW_VERIFICATION_ERROR',
            ),
        },
    ),
    Device(
        'S666LN',
        'itel RS4',
        {
            'sec_get_vfy_policy': PatchStage(
                'sec_get_vfy_policy',
                pattern='00 01 00 b4 fd 7b bf a9',
                replacement='00 00 80 52 c0 03 5f d6',
                match_mode=MatchMode.ALL,
                description='Don\'t enforce secure boot policy',
            ),
            'force_green_state': PatchStage(
                'force_green_state',
                pattern='88 03 00 f0 00 e1 0c b9 c0 03 5f d6',
                replacement='88 03 00 f0 1f e1 0c b9 c0 03 5f d6',
                match_mode=MatchMode.ALL,
                description='Force boot state to always be set to green',
            ),
            'bypass_security_control': PatchStage(
                'bypass_security_control',
                pattern='e8 0b 40 b9 1f 0d 00 71 21 01 00 54',
                replacement='e8 0b 40 b9 1f 0d 00 71 1f 20 03 d5',
                match_mode=MatchMode.ALL,
                description='Skip security error branch - always execute commands',
            ),
            'spoof_sboot_state': PatchStage(
                'spoof_get_sboot_state',
                pattern='fd 7b be a9 f3 0b 00 f9 fd 03 00 91 f3 03 00 aa 20 00 80 52 c9',
                replacement='48 04 80 52 08 00 00 b9 00 00 80 52 c0 03 5f d6 1f 20 03 d5 c9',
                match_mode=MatchMode.ALL,
                description='Force sboot state to always be ATTR_SBOOT_ONLY_ENABLE_ON_SCHIP',
            ),
            'spoof_lock_state': PatchStage(
                'spoof_lock_state',
                pattern='20 02 00 b4 fd 7b be a9 f3 0b 00 f9 fd 03 00 91',
                replacement='88 00 80 52 08 00 00 b9 00 00 80 52 c0 03 5f d6',
                match_mode=MatchMode.ALL,
                description='Force lock state to always be LKS_LOCK',
            ),
            'dont_relock_seccfg': PatchStage(
                'dont_relock_seccfg',
                pattern='fd 7b be a9 f3 0b 00 f9 fd 03 00 91 f3 03 00 2a 28 00 80 52',
                replacement='00 00 80 52 c0 03 5f d6 1f 20 03 d5 1f 20 03 d5 1f 20 03 d5',
                match_mode=MatchMode.ALL,
                description='Prevent LK from relocking seccfg',
            )
        },
        cert_bypass=CertBypass.OVERRIDE
    ),
    Device(
        'rodin',
        'Redmi Turbo 4/POCO X7 Pro',
        {
            'sec_get_vfy_policy': PatchStage(
                'sec_get_vfy_policy',
                pattern='5f 24 03 d5 40 01 00 b4',
                replacement='00 00 80 52 c0 03 5f d6',
                match_mode=MatchMode.ALL,
                description='Don\'t enforce secure boot policy',
            ),
            'bypass_security_control': PatchStage(
                'bypass_security_control',
                pattern='28 17 40 b9 c8 01 00 34',
                replacement='28 17 40 b9 1f 20 03 d5',
                match_mode=MatchMode.ALL,
                description='Skip security error branch - always execute commands',
            ),
            'spoof_sboot_state': PatchStage(
                'spoof_get_sboot_state',
                pattern='3f 23 03 d5 fd 7b be a9 f3 0b 00 f9 fd 03 00 91 f3 03 00 aa 20 00 80 52',
                replacement='48 44 00 52 08 00 00 b9 00 00 80 52 c0 03 5f d6 1f 20 03 d5 1f 20 03 d5',
                match_mode=MatchMode.ALL,
                description='Force sboot state to always be ATTR_SBOOT_ONLY_ENABLE_ON_SCHIP',
            ),
            'spoof_lock_state': PatchStage(
                'spoof_lock_state',
                pattern='3f 23 03 d5 fd 7b be a9 f4 4f 01 a9 fd 03 00 91 f3 03 00 aa 86 01 00 94',
                replacement='88 00 80 52 08 00 00 b9 00 00 80 52 c0 03 5f d6 1f 20 03 d5 1f 20 03 d5',
                match_mode=MatchMode.ALL,
                description='Force lock state to always be LKS_LOCK',
            ),
            'bypass_lock_control': PatchStage(
                'bypass_lock_control',
                pattern='00 74 3d 91 c3 00 00 14 e8 0f 40 b9 1f 05 00 71 21 01 00 54',
                replacement='00 74 3d 91 c3 00 00 14 e8 0f 40 b9 1f 05 00 71 09 00 00 14',
                match_mode=MatchMode.ALL,
                description='Allow fastboot flashing regardless of lock state',
            ),
            'bypass_cmd_erase_lock_control': PatchStage(
                'bypass_cmd_erase_lock_control',
                pattern='e8 0f 40 b9 1f 05 00 71 81 00 00 54',
                replacement='e8 0f 40 b9 1f 05 00 71 04 00 00 14',
                match_mode=MatchMode.ALL,
                description='Allow fastboot erasing regardless of lock state',
            ),
            'avb_allow_verification_error': PatchStage(
                'avb_allow_verification_error',
                pattern='e1 07 9f 1a f6 17 9f 1a 15 05 88 1a',
                replacement='e1 07 9f 1a 36 00 80 52 15 05 88 1a',
                match_mode=MatchMode.ALL,
                description='Force AVB_SLOT_VERIFY_FLAGS_ALLOW_VERIFICATION_ERROR',
            ),
            'force_green_state': PatchStage(
                'force_green_state',
                pattern='e8 04 00 d0 00 c1 01 b9 bf 23 03 d5',
                replacement='e8 04 00 d0 1f c1 01 b9 bf 23 03 d5',
                match_mode=MatchMode.ALL,
                description='Force boot state to always be set to green',
            ),
        },
        cert_bypass=CertBypass.OVERRIDE
    ),
    Device(
        'duchamp',
        'Redmi K70E / POCO X6 Pro 5G ',
        {
            'sec_get_vfy_policy': PatchStage(
                'sec_get_vfy_policy',
                pattern='e0 01 00 b4 fd 7b be a9',
                replacement='00 00 80 52 c0 03 5f d6',
                match_mode=MatchMode.ALL,
                description='Don\'t enforce secure boot policy',
            ),
            'force_green_state': PatchStage(
                'force_green_state',
                pattern='48 04 00 f0 00 a1 04 b9 c0 03 5f d6',
                replacement='48 04 00 f0 1f a1 04 b9 c0 03 5f d6',
                match_mode=MatchMode.ALL,
                description='Force boot state to always be set to green',
            ),
            'bypass_security_control': PatchStage(
                'bypass_security_control',
                pattern='88 17 40 b9 c8 01 00 34',
                replacement='88 17 40 b9 1f 20 03 d5',
                match_mode=MatchMode.ALL,
                description='Skip security error branch - always execute commands',
            ),
            'bypass_lock_control': PatchStage(
                'bypass_lock_control',
                pattern='1f 0d 00 71 21 01 00 54',
                replacement='1f 0d 00 71 1f 20 03 d5',
                match_mode=MatchMode.ALL,
                description='Skip lock error branch - always execute commands',
            ),
            'bypass_cmd_erase_lock_control': PatchStage(
                'bypass_cmd_erase_lock_control',
                pattern='1f 05 00 71 81 00 00 54 20 05 00 b0',
                replacement='1f 05 00 71 04 00 00 14 20 05 00 b0',
                match_mode=MatchMode.ALL,
                description='Skip security error branch - always execute commands',
            ),
            'bypass_cmd_flash_control': PatchStage(
                'bypass_cmd_flash_control',
                pattern='f6 8f 00 94 60 01 00 34',
                replacement='f6 8f 00 94 16 00 00 14',
                match_mode=MatchMode.ALL,
                description='Skip lock error branch - always execute commands',
            ),
            'spoof_sboot_state': PatchStage(
                'spoof_get_sboot_state',
                pattern='fd 7b be a9 f3 0b 00 f9 fd 03 00 91 f3 03 00 aa 20 00 80 52',
                replacement='48 04 80 52 08 00 00 b9 00 00 80 52 c0 03 5f d6 1f 20 03 d5',
                match_mode=MatchMode.ALL,
                description='Force sboot state to always be ATTR_SBOOT_ONLY_ENABLE_ON_SCHIP',
            ),
            'spoof_lock_state': PatchStage(
                'spoof_lock_state',
                pattern='20 02 00 b4 fd 7b be a9 f3 0b 00 f9 fd 03 00 91',
                replacement='88 00 80 52 08 00 00 b9 00 00 80 52 c0 03 5f d6',
                match_mode=MatchMode.ALL,
                description='Force lock state to always be LKS_LOCK',
            ),
            'spoof_custom_lock_state': PatchStage(
                'spoof_custom_lock_state',
                pattern='ff 43 05 d1 fd 7b 12 a9 fc 57 13 a9 f4 4f 14 a9 ',
                replacement='81 00 80 d2 01 00 00 b9 00 00 80 d2 c0 03 5f d6',
                match_mode=MatchMode.ALL,
                description='Force custom lock state to always be LKS_LOCK',
            ),
            'avb_allow_verification_error': PatchStage(
                'avb_allow_verification_error',
                pattern='e1 07 9f 1a fa 17 9f 1a 15 05 88 1a',
                replacement='e1 07 9f 1a 3a 00 80 52 15 05 88 1a',
                match_mode=MatchMode.ALL,
                description='Force AVB_SLOT_VERIFY_FLAGS_ALLOW_VERIFICATION_ERROR',
            ),
        },
        cert_bypass=CertBypass.OVERRIDE
    ),
    Device(
        'dash',
        'Redmi Turbo 5 Max / POCO X8 Pro Max',
        {
            'avb_allow_verification_error': PatchStage(
                'avb_allow_verification_error',
                pattern='e1 07 9f 1a f6 17 9f 1a 15 05 88 1a',
                replacement='e1 07 9f 1a 36 00 80 52 15 05 88 1a',
                match_mode=MatchMode.ALL,
                description='Force AVB_SLOT_VERIFY_FLAGS_ALLOW_VERIFICATION_ERROR',
            ),
            'force_green_state': PatchStage(
                'force_green_state',
                pattern='3f 23 03 d5 c8 05 00 90 00 91 09 b9',
                replacement='3f 23 03 d5 c8 05 00 90 1f 91 09 b9',
                match_mode=MatchMode.ALL,
                description='Force boot state to always be set to green',
            ),
            'spoof_lock_state': PatchStage(
                'spoof_lock_state',
                pattern='3f 23 03 d5 fd 7b be a9 f4 4f 01 a9 fd 03 00 91 f3 03 00 aa 7f 01 00 94',
                replacement='88 00 80 52 08 00 00 b9 00 00 80 52 c0 03 5f d6 1f 20 03 d5 1f 20 03 d5',
                match_mode=MatchMode.ALL,
                description='Force lock state to always be LKS_LOCK',
            ),
            'bypass_lock_control': PatchStage(
                'bypass_lock_control',
                pattern='1f 0d 00 71 21 01 00 54',
                replacement='1f 0d 00 71 1f 20 03 d5',
                match_mode=MatchMode.ALL,
                description='Skip lock error branch - always execute commands',
            ),
            'bypass_cmd_flash_control': PatchStage(
                'bypass_cmd_flash_control',
                pattern='f9 c7 01 94 80 00 00 34',
                replacement='f9 c7 01 94 04 00 00 14',
                match_mode=MatchMode.ALL,
                description='Allow fastboot flashing regardless of lock state',
            ),
            'bypass_cmd_erase_lock_control': PatchStage(
                'bypass_cmd_erase_lock_control',
                pattern='e8 07 40 b9 1f 05 00 71 81 00 00 54',
                replacement='e8 0f 40 b9 1f 05 00 71 04 00 00 14',
                match_mode=MatchMode.ALL,
                description='Allow fastboot erasing regardless of lock state',
            ),
            'bypass_security_control': PatchStage(
                'bypass_security_control',
                pattern='28 17 40 b9 c8 01 00 34',
                replacement='28 17 40 b9 1f 20 03 d5',
                match_mode=MatchMode.ALL,
                description='Skip security error branch - always execute commands',
            ),
        },
        cert_bypass=CertBypass.OVERRIDE,
    ),
    Device(
        'xaga',
        'Redmi Note 11T Pro/Pro+/POCO X4 GT/Redmi K50i',
        {
            'sec_get_vfy_policy': PatchStage(
                'sec_get_vfy_policy',
                pattern='20 02 00 b4 fd 7b be a9 f3 0b 00 f9 fd 03 00 91 3a 00 00 94',
                replacement='e0 03 1f 2a c0 03 5f d6 1f 20 03 d5 1f 20 03 d5 1f 20 03 d5',
                match_mode=MatchMode.ALL,
                description='Don\'t enforce secure boot policy',
            ),
            'force_green_state': PatchStage(
                'force_green_state',
                pattern='68 03 00 b0 00 49 02 b9 c0 03 5f d6',
                replacement='68 03 00 b0 1f 49 02 b9 c0 03 5f d6',
                match_mode=MatchMode.ALL,
                description='Force boot state to always be set to green',
            ),
            'bypass_security_control': PatchStage(
                'bypass_security_control',
                pattern='e8 0b 40 b9 1f 0d 00 71 21 01 00 54',
                replacement='e8 0b 40 b9 1f 0d 00 71 1f 20 03 d5',
                match_mode=MatchMode.ALL,
                description='Skip security error branch - always execute commands',
            ),
            'bypass_cmd_erase_lock_control': PatchStage(
                'bypass_cmd_erase_lock_control',
                pattern='a8 1f 40 b9 1f 05 00 71 81 00 00 54',
                replacement='a8 1f 40 b9 1f 05 00 71 04 00 00 14',
                match_mode=MatchMode.ALL,
                description='Skip lock error branch - always execute erase',
            ),
            'bypass_cmd_flash_control': PatchStage(
                'bypass_cmd_flash_control',
                pattern='e8 07 40 b9 1f 05 00 71 21 01 00 54',
                replacement='e8 07 40 b9 1f 05 00 71 09 00 00 14',
                match_mode=MatchMode.ALL,
                description='Skip lock error branch - always execute flash',
            ),
            'spoof_sboot_state': PatchStage(
                'spoof_get_sboot_state',
                pattern='fd 7b be a9 f3 0b 00 f9 fd 03 00 91 f3 03 00 aa 20 00 80 52 c9',
                replacement='48 04 80 52 08 00 00 b9 00 00 80 52 c0 03 5f d6 1f 20 03 d5 c9',
                match_mode=MatchMode.ALL,
                description='Force sboot state to always be ATTR_SBOOT_ONLY_ENABLE_ON_SCHIP',
            ),
            'spoof_lock_state': PatchStage(
                'spoof_lock_state',
                pattern='20 02 00 b4 fd 7b be a9 f3 0b 00 f9 fd 03 00 91 f3 03 00 aa',
                replacement='88 00 80 52 08 00 00 b9 00 00 80 52 c0 03 5f d6 1f 20 03 d5',
                match_mode=MatchMode.ALL,
                description='Force lock state to always be LKS_LOCK',
            ),
            'dont_relock_seccfg': PatchStage(
                'dont_relock_seccfg',
                pattern='fd 7b be a9 f3 0b 00 f9 fd 03 00 91 f3 03 00 2a 28 00 80 52',
                replacement='00 00 80 52 c0 03 5f d6 1f 20 03 d5 1f 20 03 d5 1f 20 03 d5',
                match_mode=MatchMode.ALL,
                description='Prevent LK from relocking seccfg',
            ),
            'sec_otp_ver_get': PatchStage(
                'sec_otp_ver_get',
                pattern='ff 43 01 d1 fd 7b 01 a9 f8 5f 02 a9 f6 57 03 a9 f4 4f 04 a9 fd 43 00 91 f3 03 01 aa bf c3 1f b8 c1 02 00 b4',
                replacement='e0 03 1f 2a c0 03 5f d6 1f 20 03 d5 1f 20 03 d5 1f 20 03 d5 1f 20 03 d5 1f 20 03 d5 1f 20 03 d5 1f 20 03 d5',
                match_mode=MatchMode.ALL,
                description='Force otp verification to always return success',
            ),
        },
        cert_bypass=CertBypass.WRAP
    ),
    Device(
        'plato',
        'Xiaomi 12T',
        {
            'sec_get_vfy_policy': PatchStage(
                'sec_get_vfy_policy',
                pattern='20 02 00 b4 fd 7b be a9 f3 0b 00 f9 fd 03 00 91 3a 00 00 94',
                replacement='e0 03 1f 2a c0 03 5f d6 1f 20 03 d5 1f 20 03 d5 1f 20 03 d5',
                match_mode=MatchMode.ALL,
                description='Don\'t enforce secure boot policy',
            ),
            'force_green_state': PatchStage(
                'force_green_state',
                pattern='28 03 00 b0 00 49 02 b9 c0 03 5f d6',
                replacement='28 03 00 b0 1f 49 02 b9 c0 03 5f d6',
                match_mode=MatchMode.ALL,
                description='Force boot state to always be set to green',
            ),
            'bypass_security_control': PatchStage(
                'bypass_security_control',
                pattern='e8 0b 40 b9 1f 0d 00 71 21 01 00 54',
                replacement='e8 0b 40 b9 1f 0d 00 71 1f 20 03 d5',
                match_mode=MatchMode.ALL,
                description='Skip security error branch - always execute commands',
            ),
            'bypass_cmd_erase_lock_control': PatchStage(
                'bypass_cmd_erase_lock_control',
                pattern='a8 1f 40 b9 1f 05 00 71 81 00 00 54',
                replacement='a8 1f 40 b9 1f 05 00 71 04 00 00 14',
                match_mode=MatchMode.ALL,
                description='Skip lock error branch - always execute erase',
            ),
            'bypass_cmd_flash_control': PatchStage(
                'bypass_cmd_flash_control',
                pattern='e8 07 40 b9 1f 05 00 71 21 01 00 54',
                replacement='e8 07 40 b9 1f 05 00 71 09 00 00 14',
                match_mode=MatchMode.ALL,
                description='Skip lock error branch - always execute flash',
            ),
            'spoof_sboot_state': PatchStage(
                'spoof_get_sboot_state',
                pattern='fd 7b be a9 f3 0b 00 f9 fd 03 00 91 f3 03 00 aa 20 00 80 52 c9',
                replacement='48 04 80 52 08 00 00 b9 00 00 80 52 c0 03 5f d6 1f 20 03 d5 c9',
                match_mode=MatchMode.ALL,
                description='Force sboot state to always be ATTR_SBOOT_ONLY_ENABLE_ON_SCHIP',
            ),
            'spoof_lock_state': PatchStage(
                'spoof_lock_state',
                pattern='20 02 00 b4 fd 7b be a9 f3 0b 00 f9 fd 03 00 91 f3 03 00 aa',
                replacement='88 00 80 52 08 00 00 b9 00 00 80 52 c0 03 5f d6 1f 20 03 d5',
                match_mode=MatchMode.ALL,
                description='Force lock state to always be LKS_LOCK',
            ),
            'dont_relock_seccfg': PatchStage(
                'dont_relock_seccfg',
                pattern='fd 7b be a9 f3 0b 00 f9 fd 03 00 91 f3 03 00 2a 28 00 80 52',
                replacement='00 00 80 52 c0 03 5f d6 1f 20 03 d5 1f 20 03 d5 1f 20 03 d5',
                match_mode=MatchMode.ALL,
                description='Prevent LK from relocking seccfg',
            ),
            'sec_otp_ver_get': PatchStage(
                'sec_otp_ver_get',
                pattern='ff 43 01 d1 fd 7b 01 a9 f8 5f 02 a9 f6 57 03 a9 f4 4f 04 a9 fd 43 00 91 f3 03 01 aa bf c3 1f b8 c1 02 00 b4',
                replacement='e0 03 1f 2a c0 03 5f d6 1f 20 03 d5 1f 20 03 d5 1f 20 03 d5 1f 20 03 d5 1f 20 03 d5 1f 20 03 d5 1f 20 03 d5',
                match_mode=MatchMode.ALL,
                description='Force otp verification to always return success',
            ),
        },
        cert_bypass=CertBypass.WRAP
    ),
    Device(
        'stone',
        'Xiaomi POCO M5',
        {
            'stage1': PayloadStage(
                'stage1',
                0xFFFF000050F25658,
                0xFFFF000050F04A40,
                description='Pre-platform initialization stage',
            ),
            'stage2': PayloadStage(
                'stage2',
                0xFFFF000050F08030,
                0xFFFF000050F0D998,
                description='Pre-fastboot initialization stage',
            ),
            'stage3': PayloadStage(
                'stage3',
                0xFFFF000050F229C8,
                0xFFFF000050F0D9B4,
                description='Linux initialization stage',
            ),

            'sec_get_vfy_policy': PatchStage(
                'sec_get_vfy_policy',
                pattern='00 01 00 b4 fd 7b bf a9',
                replacement='00 00 80 52 c0 03 5f d6',
                match_mode=MatchMode.ALL,
                description='Don\'t enforce secure boot policy',
            ),
            'force_green_state': PatchStage(
                'force_green_state',
                pattern='e8 02 00 90 00 e9 4a b9 c0 03 5f d6 e8 02 00 90 00 e9 0a b9 c0 03 5f d6',
                replacement='e8 02 00 90 1f e9 4a b9 c0 03 5f d6 e8 02 00 90 1f e9 0a b9 c0 03 5f d6',
                match_mode=MatchMode.ALL,
                description='Force boot state to always be set to green',
            ),
            'force_green_state_aux': PatchStage(
                'force_green_state_aux',
                pattern='a8 04 00 f0 00 19 0c b9 c0 03 5f d6',
                replacement='a8 04 00 f0 1f 19 0c b9 c0 03 5f d6',
                match_mode=MatchMode.ALL,
                description='Force secondary boot status to always be green',
            ),
            'bypass_cmd_flash_control': PatchStage(
                'bypass_cmd_flash_control',
                pattern='E0 23 00 91 EE 8C 00 94 E8 0F 40 B9 68 00 00 34 48 17 40 B9 68 00 00 34 48 1B 40 B9 28 01 00 34 E8 0B 40 B9 1F 0D 00 71 C0 00 00 54',
                replacement='E0 23 00 91 EE 8C 00 94 E8 0F 40 B9 68 00 00 34 48 17 40 B9 68 00 00 34 48 1B 40 B9 09 00 00 14 E8 0B 40 B9 1F 0D 00 71 C0 00 00 54',
                match_mode=MatchMode.ALL,
                partition='lk',
                description='Skip lock error branch - always execute flash',
            ),
            'bypass_cmd_erase_lock_control': PatchStage(
                'bypass_cmd_erase_lock_control',
                pattern='A8 52 40 B9 1F 05 00 71 A1 ED FF 54 E8 0F 40 B9 1F 05 00 71 61 00 00 54 48 17 40 B9 48 0B 00 34 48 1B 40 B9 F8 0B 40 B9 08 06 00 34',
                replacement='A8 52 40 B9 1F 05 00 71 A1 ED FF 54 E8 0F 40 B9 1F 05 00 71 61 00 00 54 48 17 40 B9 1f 20 03 d5 48 1B 40 B9 F8 0B 40 B9 08 06 00 34',
                match_mode=MatchMode.ALL,
                partition='lk',
                description='Skip lock error branch - always execute erase',
            ),
            'spoof_sboot_state': PatchStage(
                'spoof_get_sboot_state',
                pattern='fd 7b be a9 f3 0b 00 f9 fd 03 00 91 f3 03 00 aa 20 00 80 52',
                replacement='48 44 00 52 08 00 00 b9 00 00 80 52 c0 03 5f d6 1f 20 03 d5',
                match_mode=MatchMode.ALL,
                description='Force sboot state to always be ATTR_SBOOT_ONLY_ENABLE_ON_SCHIP',
            ),
            'spoof_lock_state': PatchStage(
                'spoof_lock_state',
                pattern='20 02 00 b4 fd 7b be a9 f3 0b 00 f9 fd 03 00 91',
                replacement='88 00 80 52 08 00 00 b9 00 00 80 52 c0 03 5f d6',
                match_mode=MatchMode.ALL,
                description='Force lock state to always be LKS_LOCK',
            ),
            'spoof_custom_lock_state': PatchStage(
                'spoof_custom_lock_state',
                pattern='fd 7b be a9 f3 0b 00 f9 fd 03 00 91 f3 03 00 aa 00 03 00 f0 00 54 14 91 18 cf 00 94',
                replacement='88 00 80 52 08 00 00 b9 00 00 80 52 c0 03 5f d6 1f 20 03 d5 1f 20 03 d5 1f 20 03 d5',
                match_mode=MatchMode.ALL,
                description='Force Xiaomi custom lock state to always be LKS_LOCK',
            ),
            'dont_relock_seccfg': PatchStage(
                'dont_relock_seccfg',
                pattern='fd 7b be a9 f4 4f 01 a9 fd 03 00 91 d3 00 86 52 f4 03 00 2a 13 02 a0 72 7d 23 01 94 80 00 00 34',
                replacement='00 00 80 52 c0 03 5f d6 fd 03 00 91 d3 00 86 52 f4 03 00 2a 13 02 a0 72 7d 23 01 94 80 00 00 34',
                match_mode=MatchMode.ALL,
                partition='lk',
                description='Prevent LK from relocking seccfg',
            ),
            'avb_allow_verification_error': PatchStage(
                'avb_allow_verification_error',
                pattern='75 01 00 35 3c 00 80 52 40 00 80 52 0a 00 00 14',
                replacement='1f 20 03 d5 3c 00 80 52 40 00 80 52 0a 00 00 14',
                match_mode=MatchMode.ALL,
                partition='lk',
                description='Force AVB_SLOT_VERIFY_FLAGS_ALLOW_VERIFICATION_ERROR',
            ),
            'reboot_recovery_keep_slot': PatchStage(
                'reboot_recovery_keep_slot',
                pattern='e9 5c 01 94 03 00 83 52 e0 03 13 aa e1 03 14 aa e2 03 1f aa 2e 50 01 94 f5 03 00 aa',
                replacement='e9 5c 01 94 03 00 81 52 e0 03 13 aa e1 03 14 aa e2 03 1f aa 2e 50 01 94 f5 03 00 aa',
                match_mode=MatchMode.ALL,
                partition='lk',
                description='Limit reboot BCB write to 0x800 so bootctrl slot metadata at misc+0x800 is preserved',
            ),
        },
        cert_bypass=CertBypass.WRAP
    ),
    Device(
        'stone14',
        'Xiaomi POCO M5 (Android 14)',
        {
            'sec_get_vfy_policy': PatchStage(
                'sec_get_vfy_policy',
                pattern='FF C3 00 D1 FD 7B 01 A9 F4 4F 02 A9 FD 43 00 91 F3 03 00 2A A0 13 00 D1 BF C3 1F B8 FF 0B 00 B9 AA 2A 00 94 A0 00 00 34 E1 03 00 2A A0 01 00 F0 00 C0 3F 91 07 00 00 14',
                replacement='FF C3 00 D1 FD 7B 01 A9 F4 4F 02 A9 FD 43 00 91 F3 03 00 2A 1F 20 03 D5 BF C3 1F B8 FF 0B 00 B9 1E 00 00 14 1F 20 03 D5 1F 20 03 D5 1F 20 03 D5 1F 20 03 D5 1F 20 03 D5',
                match_mode=MatchMode.ALL,
                description='Don\'t enforce secure boot policy',
            ),
            'force_green_state': PatchStage(
                'force_green_state',
                pattern='C8 02 00 F0 00 E9 0A B9 C0 03 5F D6',
                replacement='C8 02 00 F0 1F E9 0A B9 C0 03 5F D6',
                match_mode=MatchMode.ALL,
                description='Force boot state to always be green',
            ),
            'sec_otp_ver_get': PatchStage(
                'sec_otp_ver_get',
                pattern='FF 43 01 D1 FD 7B 01 A9 F8 5F 02 A9 F6 57 03 A9 F4 4F 04 A9 FD 43 00 91 F3 03 01 AA BF C3 1F B8 C1 02 00 B4 08 05 00 F0 08 D1 49 39 34 01 88 52 14 02 A0 72 1F 05 00 71 A1 02 00 54 08 05 00 F0 09 79 42 B9 49 01 00 34 08 02 00 F0 08 81 31 91 08 21 00 91',
                replacement='E0 03 1F 2A 3F 00 00 B9 C0 03 5F D6 1F 20 03 D5 1F 20 03 D5 1F 20 03 D5 1F 20 03 D5 1F 20 03 D5 1F 20 03 D5 08 05 00 F0 08 D1 49 39 34 01 88 52 14 02 A0 72 1F 05 00 71 A1 02 00 54 08 05 00 F0 09 79 42 B9 49 01 00 34 08 02 00 F0 08 81 31 91 08 21 00 91',
                match_mode=MatchMode.ALL,
                description='Force otp verification to always return success',
            ),
            'spoof_lock_state': PatchStage(
                'spoof_lock_state',
                pattern='FF 03 01 D1 FD 7B 01 A9 F5 13 00 F9 F4 4F 03 A9 FD 43 00 91 F3 03 00 AA 95 00 80 52 A0 73 00 91 B5 57 03 29 34 23 01 94 F4 03 00 2A',
                replacement='88 00 80 52 08 00 00 B9 00 00 80 52 C0 03 5F D6 FD 43 00 91 F3 03 00 AA 95 00 80 52 A0 73 00 91 B5 57 03 29 34 23 01 94 F4 03 00 2A',
                match_mode=MatchMode.ALL,
                description='Force sec_get_lock_state to return 0 with *out=4 (LKS_LOCK); skip RPMB compare',
            ),
            'dont_relock_seccfg': PatchStage(
                'dont_relock_seccfg',
                pattern='FD 7B BE A9 F3 0B 00 F9 FD 03 00 91 F3 03 00 2A 28 00 80 52 A0 73 00 91 A8 1F 00 B9 D2 DB FE 97 80 00 00 34',
                replacement='00 00 80 52 C0 03 5F D6 1F 20 03 D5 1F 20 03 D5 1F 20 03 D5 1F 20 03 D5 1F 20 03 D5 1F 20 03 D5 1F 20 03 D5',
                match_mode=MatchMode.ALL,
                description='Prevent LK from relocking seccfg',
            ),
            'bypass_cmd_lock_control': PatchStage(
                'bypass_cmd_lock_control',
                pattern='48 1B 40 B9 28 01 00 34 E8 0B 40 B9 1F 0D 00 71 C0 00 00 54',
                replacement='48 1B 40 B9 09 00 00 14 E8 0B 40 B9 1F 0D 00 71 C0 00 00 54',
                match_mode=MatchMode.ALL,
                partition='lk',
                description='Always execute fastboot handler regardless of cmd->lock_control flag',
            ),
            'bypass_cmd_security_control': PatchStage(
                'bypass_cmd_security_control',
                pattern='A8 52 40 B9 1F 05 00 71 A1 ED FF 54 E8 0F 40 B9 1F 05 00 71 61 00 00 54 48 17 40 B9 48 0B 00 34',
                replacement='A8 52 40 B9 1F 05 00 71 A1 ED FF 54 E8 0F 40 B9 1F 05 00 71 03 00 00 14 48 17 40 B9 48 0B 00 34',
                match_mode=MatchMode.ALL,
                description='Skip sboot==1 security_control gate (always pass)',
            ),
            'spoof_sboot_state': PatchStage(
                'spoof_sboot_state',
                pattern='FD 7B BE A9 F3 0B 00 F9 FD 03 00 91 F3 03 00 AA 20 00 80 52 C9 FF FF 97 60 02 00 B9 F3 0B 40 F9 E0 03 1F 2A FD 7B C2 A8 C0 03 5F D6',
                replacement='48 04 80 52 08 00 00 B9 00 00 80 52 C0 03 5F D6 1F 20 03 D5 C9 FF FF 97 60 02 00 B9 F3 0B 40 F9 E0 03 1F 2A FD 7B C2 A8 C0 03 5F D6',
                match_mode=MatchMode.FIRST,
                description='Force sboot state to always be ATTR_SBOOT_ONLY_ENABLE_ON_SCHIP (0x22)',
            ),
            'avb_allow_verification_error': PatchStage(
                'avb_allow_verification_error',
                pattern='9D 7D FF 97 F5 03 00 2A 40 02 00 F0 00 84 3A 91 E1 03 15 2A D8 4C 00 94 75 01 00 35 3C 00 80 52 40 00 80 52 0A 00 00 14',
                replacement='9D 7D FF 97 F5 03 00 2A 40 02 00 F0 00 84 3A 91 E1 03 15 2A D8 4C 00 94 1F 20 03 D5 3C 00 80 52 40 00 80 52 0A 00 00 14',
                match_mode=MatchMode.ALL,
                description='Force AVB_SLOT_VERIFY_FLAGS_ALLOW_VERIFICATION_ERROR',
            ),
        },
        cert_bypass=CertBypass.WRAP,
    ),
]
