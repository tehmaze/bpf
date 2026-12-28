package verifier

import "github.com/tehmaze/bpf"

// The tables of this file are what Linux 6.12 to 7.4 take from a tp_btf
// program, measured in qemu on the kernels of internal/harness/vmrun/kernels.txt:
// each pointer argument of each tracepoint of their BTF, loaded and then read.
// TestTracepointArgsVerdict of internal/harness/loadcheck compares Verify with
// the running kernel on every one of them.

// rawTPReleases are the releases of the columns of [rawTPArgs].
var rawTPReleases = [...]bpf.KernelVersion{
	{Major: 6, Minor: 12},
	{Major: 6, Minor: 18},
	{Major: 6, Minor: 19},
	{Major: 7, Minor: 0},
	{Major: 7, Minor: 1},
	{Major: 7, Minor: 2},
	{Major: 7, Minor: 3},
	{Major: 7, Minor: 4},
}

// rawTPArgs are the arguments that some release does not hand out as a pointer
// that is never NULL, with one letter per release of [rawTPReleases]: n for a
// pointer that has to be checked for NULL, s for a scalar (the argument may
// hold an error number), u for an untrusted pointer, t for a pointer that is
// never NULL and - where the release does not have the argument.
var rawTPArgs = map[rawTPArg]string{
	{"break_lease_block", 1}:         "nnnnnnnn",
	{"break_lease_noblock", 1}:       "nnnnnnnn",
	{"break_lease_unblock", 1}:       "nnnnnnnn",
	{"fcntl_setlk", 1}:               "nnnnnnnn",
	{"fib_table_lookup", 2}:          "nnnnnnnn",
	{"flock_lock_inode", 1}:          "nnnnnnnn",
	{"folio_wait_writeback", 1}:      "nnnnnnnn",
	{"generic_delete_lease", 1}:      "nnnnnnnn",
	{"hugetlbfs_alloc_inode", 1}:     "-nnnnnnn",
	{"kfree_skb", 3}:                 "nnnnnnnn",
	{"locks_remove_posix", 1}:        "nnnnnnnn",
	{"mm_page_alloc", 0}:             "nnnnnnnn",
	{"mm_page_alloc_zone_locked", 0}: "nnnnnnnn",
	{"mm_page_pcpu_drain", 0}:        "nnnnnnnn",
	{"mr_integ_alloc", 3}:            "ssssssss",
	{"neigh_create", 3}:              "uuttttuu",
	{"netfs_failure", 1}:             "nnnnnnnn",
	{"netfs_folioq", 0}:              "tnnnnnnn",
	{"posix_lock_inode", 1}:          "nnnnnnnn",
	{"qdisc_dequeue", 3}:             "nnnnnnnn",
	{"sched_pi_setprio", 1}:          "nnnnnnnn",
	{"sched_process_wait", 0}:        "nntttnnn",
	{"sched_stick_numa", 2}:          "n-------",
	{"sched_swap_numa", 2}:           "n-------",
	{"signal_deliver", 1}:            "sstttsss",
	{"signal_generate", 1}:           "sstttsss",
	{"tcp_send_reset", 0}:            "nnnnnnnn",
	{"tcp_send_reset", 1}:            "nnnnnnnn",
	{"tcp_sendmsg_locked", 2}:        "-nnnnnnn",
	{"time_out_leases", 1}:           "nnnnnnnn",
	{"tmigr_update_events", 0}:       "nnnnnnnn",
	{"writeback_dirty_folio", 1}:     "nnnnnnnn",
}

// rawTPMeasured lists the tracepoints that were measured, separated by spaces.
// An argument of one of them that is not in [rawTPArgs] is never NULL.
const rawTPMeasured = "" +
	"9p_client_req 9p_client_res 9p_fid_ref 9p_protocol_dump ack_update_msk " +
	"add_device_to_group alarmtimer_cancel alarmtimer_fired alarmtimer_start " +
	"alarmtimer_suspend alloc_vmap_area amd_pstate_cppc_req2 amd_pstate_epp_perf " +
	"amd_pstate_perf attach_device_to_domain balance_dirty_pages bdi_dirty_ratelimit " +
	"blk_zone_append_update_request_bio blk_zone_wplug_bio blkdev_zone_mgmt " +
	"block_bio_backmerge block_bio_bounce block_bio_complete block_bio_frontmerge " +
	"block_bio_queue block_bio_remap block_dirty_buffer block_getrq block_io_done " +
	"block_io_start block_plug block_rq_complete block_rq_error block_rq_insert block_rq_issue " +
	"block_rq_merge block_rq_remap block_rq_requeue block_rq_tag_wait block_split " +
	"block_touch_buffer block_unplug bpf_test_finish bpf_trace_printk bpf_trigger_tp " +
	"bpf_xdp_link_attach_failed break_lease break_lease_block break_lease_noblock " +
	"break_lease_unblock cache_tag_assign cache_tag_flush_all cache_tag_flush_range " +
	"cache_tag_flush_range_np cache_tag_unassign call_function_entry call_function_exit " +
	"call_function_single_entry call_function_single_exit cap_capable cdev_update " +
	"cgroup_attach_task cgroup_destroy_root cgroup_freeze cgroup_mkdir cgroup_notify_frozen " +
	"cgroup_notify_populated cgroup_release cgroup_remount cgroup_rename cgroup_rmdir " +
	"cgroup_rstat_cpu_lock_contended cgroup_rstat_cpu_lock_contended_fastpath " +
	"cgroup_rstat_cpu_locked cgroup_rstat_cpu_locked_fastpath cgroup_rstat_cpu_unlock " +
	"cgroup_rstat_cpu_unlock_fastpath cgroup_rstat_lock_contended cgroup_rstat_locked " +
	"cgroup_rstat_unlock cgroup_setup_root cgroup_transfer_tasks cgroup_unfreeze clock_disable " +
	"clock_enable clock_set_rate cm_add_one cm_disconnect cm_event_done cm_event_handler " +
	"cm_force_disconnect cm_id_attach cm_id_destroy cm_prepare_mra cm_qp_create cm_qp_destroy " +
	"cm_remove_one cm_req_handler cm_send_mra cm_send_rej cm_send_rep cm_send_req cm_send_rtu " +
	"cm_send_sidr_rep cm_send_sidr_req cm_sent_drep cm_sent_dreq compact_retry console " +
	"consume_skb contended_release contention_begin contention_end coredump count_memcg_events " +
	"cpu_frequency cpu_frequency_limits cpu_idle cpu_idle_miss cpuhp_enter cpuhp_exit " +
	"cpuhp_multi_enter cq_alloc cq_alloc_error cq_drain_complete cq_free cq_modify cq_poll " +
	"cq_process cq_reschedule cq_schedule csd_function_entry csd_function_exit csd_queue_cpu " +
	"ctime_ns_xchg ctime_xchg_skip deferred_error_apic_entry deferred_error_apic_exit " +
	"dev_pm_qos_add_request dev_pm_qos_remove_request dev_pm_qos_update_request " +
	"device_pm_callback_end device_pm_callback_start devres_log disk_zone_wplug_add_bio " +
	"dma_alloc dma_alloc_pages dma_alloc_sgt dma_alloc_sgt_err dma_buf_detach " +
	"dma_buf_dynamic_attach dma_buf_export dma_buf_fd dma_buf_get dma_buf_mmap " +
	"dma_buf_mmap_internal dma_buf_put dma_fence_destroy dma_fence_emit " +
	"dma_fence_enable_signal dma_fence_init dma_fence_signaled dma_fence_wait_end " +
	"dma_fence_wait_start dma_free dma_free_pages dma_free_sgt dma_map_page dma_map_phys " +
	"dma_map_resource dma_map_sg dma_map_sg_err dma_sync_sg_for_cpu dma_sync_sg_for_device " +
	"dma_sync_single_for_cpu dma_sync_single_for_device dma_unmap_page dma_unmap_phys " +
	"dma_unmap_resource dma_unmap_sg dql_stall_detected emulate_vsyscall error_apic_entry " +
	"error_apic_exit error_report_end exit_mmap fcntl_setlk fib6_table_lookup fib_table_lookup " +
	"file_check_and_advance_wb_err filemap_set_wb_err fill_mg_cmtime finish_task_reaping " +
	"flock_lock_inode flush_foreign folio_wait_writeback free_vmap_area_noflush fsnotify " +
	"fsverity_enable fsverity_merkle_hit fsverity_tree_done fsverity_verify_data_block " +
	"fsverity_verify_merkle_block generic_add_lease generic_delete_lease get_mapping_status " +
	"global_dirty_state guest_halt_poll_ns hrtimer_cancel hrtimer_expire_entry " +
	"hrtimer_expire_exit hrtimer_init hrtimer_rearm hrtimer_setup hrtimer_start " +
	"hrtimer_start_expired hugetlbfs_alloc_inode hugetlbfs_destroy_inode hugetlbfs_evict_inode " +
	"hugetlbfs_fallocate hugetlbfs_free_inode hugetlbfs_setattr hwmon_attr_show " +
	"hwmon_attr_show_string hwmon_attr_store i2c_read i2c_reply i2c_result i2c_write " +
	"ib_mad_create_agent ib_mad_error_handler ib_mad_handle_ib_smi ib_mad_handle_opa_smi " +
	"ib_mad_handle_out_ib_smi ib_mad_handle_out_opa_smi ib_mad_ib_send_mad " +
	"ib_mad_recv_done_agent ib_mad_recv_done_handler ib_mad_send_done_agent " +
	"ib_mad_send_done_handler ib_mad_send_done_resend ib_mad_unregister_agent icm_dreq_skipped " +
	"icm_dreq_unknown_err icm_establish_err icm_handler_err icm_insert_failed_err " +
	"icm_issue_drep icm_issue_rej icm_mad_send_err icm_mra_unknown_err icm_no_listener_err " +
	"icm_no_priv_err icm_prepare_mra_unknown_err icm_qp_init_err icm_qp_rtr_err icm_qp_rts_err " +
	"icm_rej_unknown_err icm_remote_no_priv_err icm_rep_unknown_err icm_send_cm_rtu_err " +
	"icm_send_drep icm_send_drep_err icm_send_dreq icm_send_dup_rep icm_send_dup_req " +
	"icm_send_mra icm_send_mra_unknown_err icm_send_rej icm_send_rep icm_send_rep_err " +
	"icm_send_req icm_send_rtu icm_send_sidr_rep icm_send_sidr_req icm_send_unknown_rej_err " +
	"icm_staleconn_err icmp_send inet_sk_error_report inet_sock_set_state initcall_finish " +
	"initcall_level initcall_start inode_foreign_history inode_set_ctime_to_ts " +
	"inode_switch_wbs inode_switch_wbs_queue io_page_fault io_uring_complete " +
	"io_uring_cqe_overflow io_uring_cqring_wait io_uring_create io_uring_defer " +
	"io_uring_fail_link io_uring_file_get io_uring_link io_uring_local_work_run " +
	"io_uring_poll_arm io_uring_queue_async_work io_uring_register io_uring_req_failed " +
	"io_uring_short_write io_uring_submit_req io_uring_task_add io_uring_task_work_run " +
	"iocost_inuse_adjust iocost_inuse_shortage iocost_inuse_transfer iocost_ioc_vrate_adj " +
	"iocost_iocg_activate iocost_iocg_forgive_debt iocost_iocg_idle iomap_add_to_ioend " +
	"iomap_dio_complete iomap_dio_invalidate_fail iomap_dio_rw_begin iomap_dio_rw_queued " +
	"iomap_invalidate_folio iomap_iter iomap_iter_dstmap iomap_iter_srcmap iomap_readahead " +
	"iomap_readpage iomap_release_folio iomap_writeback_folio iomap_writepage " +
	"iomap_writepage_map iomap_zero_iter ipi_entry ipi_exit ipi_raise ipi_send_cpu " +
	"ipi_send_cpumask irq_handler_entry irq_handler_exit irq_matrix_alloc " +
	"irq_matrix_alloc_managed irq_matrix_alloc_reserved irq_matrix_assign " +
	"irq_matrix_assign_system irq_matrix_free irq_matrix_offline irq_matrix_online " +
	"irq_matrix_remove_managed irq_matrix_remove_reserved irq_matrix_reserve " +
	"irq_matrix_reserve_managed irq_work_entry irq_work_exit itimer_expire itimer_state kfree " +
	"kfree_skb kmalloc kmem_cache_alloc kmem_cache_free kyber_adjust kyber_latency " +
	"kyber_throttled leases_conflict local_timer_entry local_timer_exit locks_get_lock_context " +
	"locks_remove_posix ma_op ma_read ma_write map mark_victim mce_record mdio_access " +
	"mei_pci_cfg_read mei_reg_read mei_reg_write mem_connect mem_disconnect mem_return_failed " +
	"memcg_flush_stats mm_alloc_contig_migrate_range_info mm_calculate_totalreserve_pages " +
	"mm_compaction_begin mm_compaction_defer_compaction mm_compaction_defer_reset " +
	"mm_compaction_deferred mm_compaction_end mm_compaction_fast_isolate_freepages " +
	"mm_compaction_finished mm_compaction_isolate_freepages mm_compaction_isolate_migratepages " +
	"mm_compaction_kcompactd_sleep mm_compaction_kcompactd_wake mm_compaction_migratepages " +
	"mm_compaction_suitable mm_compaction_try_to_compact_pages mm_compaction_wakeup_kcompactd " +
	"mm_filemap_add_to_page_cache mm_filemap_delete_from_page_cache mm_filemap_fault " +
	"mm_filemap_get_pages mm_filemap_map_pages mm_lru_activate mm_lru_add_drain_all_tp " +
	"mm_lru_add_drain_tp mm_lru_insertion mm_migrate_pages mm_migrate_pages_start " +
	"mm_page_alloc mm_page_alloc_extfrag mm_page_alloc_zone_locked mm_page_free " +
	"mm_page_free_batched mm_page_pcpu_drain mm_setup_per_zone_lowmem_reserve " +
	"mm_setup_per_zone_wmarks mm_shrink_slab_end mm_shrink_slab_start " +
	"mm_vmscan_balance_pgdat_begin mm_vmscan_balance_pgdat_end mm_vmscan_direct_reclaim_begin " +
	"mm_vmscan_direct_reclaim_end mm_vmscan_kswapd_clear_hopeless " +
	"mm_vmscan_kswapd_reclaim_fail mm_vmscan_kswapd_sleep mm_vmscan_kswapd_wake " +
	"mm_vmscan_lru_isolate mm_vmscan_lru_shrink_active mm_vmscan_lru_shrink_inactive " +
	"mm_vmscan_memcg_reclaim_begin mm_vmscan_memcg_reclaim_end " +
	"mm_vmscan_memcg_softlimit_reclaim_begin mm_vmscan_memcg_softlimit_reclaim_end " +
	"mm_vmscan_node_reclaim_begin mm_vmscan_node_reclaim_end mm_vmscan_reclaim_pages " +
	"mm_vmscan_throttled mm_vmscan_wakeup_kswapd mm_vmscan_write_folio " +
	"mmap_lock_acquire_returned mmap_lock_released mmap_lock_start_locking " +
	"mod_memcg_lruvec_state mod_memcg_state module_free module_get module_load module_put " +
	"module_request mptcp_rcvbuf_grow mptcp_sendmsg_frag mptcp_subflow_get_send mr_alloc " +
	"mr_dereg mr_integ_alloc napi_gro_frags_entry napi_gro_frags_exit napi_gro_receive_entry " +
	"napi_gro_receive_exit napi_poll neigh_cleanup_and_release neigh_create " +
	"neigh_event_send_dead neigh_event_send_done neigh_timer_handler neigh_update " +
	"neigh_update_done net_dev_queue net_dev_start_xmit net_dev_xmit net_dev_xmit_timeout " +
	"netfs_collect netfs_collect_folio netfs_collect_gap netfs_collect_sreq " +
	"netfs_collect_state netfs_collect_stream netfs_copy2cache netfs_donate netfs_failure " +
	"netfs_folio netfs_folioq netfs_progress netfs_read netfs_read_progress_at netfs_rreq " +
	"netfs_rreq_ref netfs_sreq netfs_sreq_ref netfs_write netfs_write_iter netif_receive_skb " +
	"netif_receive_skb_entry netif_receive_skb_exit netif_receive_skb_list_entry " +
	"netif_receive_skb_list_exit netif_rx netif_rx_entry netif_rx_exit netlink_extack " +
	"nmi_handler notifier_register notifier_run notifier_unregister oom_score_adj_update " +
	"page_cache_async_ra page_cache_ra_order page_cache_ra_unbounded page_cache_sync_ra " +
	"page_fault_kernel page_fault_user page_pool_release page_pool_state_hold " +
	"page_pool_state_release page_pool_update_nid pci_hp_event pcie_link_event " +
	"pcie_ltssm_state_transition pelt_cfs_tp pelt_dl_tp pelt_hw_tp pelt_irq_tp pelt_rt_tp " +
	"pelt_se_tp percpu_alloc_percpu percpu_alloc_percpu_fail percpu_create_chunk " +
	"percpu_destroy_chunk percpu_free_percpu pm_qos_add_request pm_qos_remove_request " +
	"pm_qos_update_flags pm_qos_update_request pm_qos_update_target posix_lock_inode " +
	"power_domain_target powernv_throttle prq_report pstate_sample purge_vmap_area_lazy " +
	"qdisc_create qdisc_dequeue qdisc_destroy qdisc_drop qdisc_enqueue qdisc_reset qi_submit " +
	"rcu_barrier rcu_batch_end rcu_batch_start rcu_callback rcu_exp_funnel_lock " +
	"rcu_exp_grace_period rcu_fqs rcu_future_grace_period rcu_grace_period " +
	"rcu_grace_period_init rcu_invoke_callback rcu_invoke_kfree_bulk_callback " +
	"rcu_invoke_kvfree_callback rcu_kvfree_callback rcu_preempt_task " +
	"rcu_quiescent_state_report rcu_segcb_stats rcu_sr_normal rcu_stall_warning " +
	"rcu_torture_read rcu_unlock_preempted_task rcu_utilization rcu_watching rdpmc read_msr " +
	"reclaim_retry_zone remove_device_from_group remove_migration_pte reschedule_entry " +
	"reschedule_exit rpm_idle rpm_resume rpm_return_int rpm_status rpm_suspend rpm_usage " +
	"rseq_ip_fixup rseq_update rss_stat rtc_alarm_irq_enable rtc_irq_set_freq " +
	"rtc_irq_set_state rtc_read_alarm rtc_read_offset rtc_read_time rtc_set_alarm " +
	"rtc_set_offset rtc_set_time rtc_timer_dequeue rtc_timer_enqueue rtc_timer_fired " +
	"sb_clear_inode_writeback sb_mark_inode_writeback sched_compute_energy_tp " +
	"sched_cpu_capacity_tp sched_dl_replenish_tp sched_dl_server_start_tp " +
	"sched_dl_server_stop_tp sched_dl_throttle_tp sched_dl_update_tp sched_entry_tp " +
	"sched_exit_tp sched_kthread_stop sched_kthread_stop_ret sched_kthread_work_execute_end " +
	"sched_kthread_work_execute_start sched_kthread_work_queue_work sched_migrate_task " +
	"sched_move_numa sched_overutilized_tp sched_pi_setprio sched_prepare_exec " +
	"sched_process_exec sched_process_exit sched_process_fork sched_process_free " +
	"sched_process_wait sched_set_need_resched_tp sched_stat_blocked sched_stat_iowait " +
	"sched_stat_runtime sched_stat_sleep sched_stat_wait sched_stick_numa sched_swap_numa " +
	"sched_switch sched_update_nr_running_tp sched_util_est_cfs_tp sched_util_est_se_tp " +
	"sched_wait_task sched_wake_idle_without_ipi sched_wakeup sched_wakeup_new sched_waking " +
	"scsi_dispatch_cmd_done scsi_dispatch_cmd_error scsi_dispatch_cmd_start " +
	"scsi_dispatch_cmd_timeout scsi_eh_wakeup selinux_audited set_migration_pte signal_deliver " +
	"signal_generate sk_data_ready skb_copy_datagram_iovec skip_task_reaping smbus_read " +
	"smbus_reply smbus_result smbus_write smc_rx_recvmsg smc_switch_to_fallback smc_tx_sendmsg " +
	"smcr_link_down sock_exceed_buf_limit sock_rcvqueue_full sock_recv_length sock_send_length " +
	"softirq_entry softirq_exit softirq_raise spurious_apic_entry spurious_apic_exit " +
	"start_task_reaping subflow_check_data_avail suspend_resume swiotlb_bounced sys_enter " +
	"sys_exit task_newtask task_prctl_unknown task_rename tasklet_entry tasklet_exit " +
	"tcp_ao_handshake_failure tcp_ao_key_not_found tcp_ao_mismatch tcp_ao_rcv_sne_update " +
	"tcp_ao_rnext_request tcp_ao_snd_sne_update tcp_ao_synack_no_key tcp_ao_wrong_maclen " +
	"tcp_bad_csum tcp_cong_state_set tcp_cwnd_reduction_tp tcp_destroy_sock " +
	"tcp_hash_ao_required tcp_hash_bad_header tcp_hash_md5_mismatch tcp_hash_md5_required " +
	"tcp_hash_md5_unexpected tcp_probe tcp_rcv_space_adjust tcp_rcvbuf_grow tcp_receive_reset " +
	"tcp_retransmit_skb tcp_retransmit_synack tcp_send_reset tcp_sendmsg_locked " +
	"thermal_apic_entry thermal_apic_exit thermal_temperature thermal_zone_trip " +
	"threshold_apic_entry threshold_apic_exit tick_stop time_out_leases timer_base_idle " +
	"timer_cancel timer_expire_entry timer_expire_exit timer_init timer_start tlb_flush " +
	"tmigr_connect_child_parent tmigr_connect_cpu_parent tmigr_cpu_active tmigr_cpu_available " +
	"tmigr_cpu_idle tmigr_cpu_new_timer tmigr_cpu_new_timer_idle tmigr_cpu_offline " +
	"tmigr_cpu_online tmigr_cpu_unavailable tmigr_group_set tmigr_group_set_cpu_active " +
	"tmigr_group_set_cpu_inactive tmigr_handle_remote tmigr_handle_remote_cpu " +
	"tmigr_update_events track_foreign_dirty udp_fail_queue_rcv_skb unmap vector_activate " +
	"vector_alloc vector_alloc_managed vector_clear vector_config vector_deactivate " +
	"vector_free_moved vector_reserve vector_reserve_managed vector_setup vector_teardown " +
	"vector_update vm_unmapped_area vma_mas_szero vma_store wake_reaper wakeup_source_activate " +
	"wakeup_source_deactivate wbc_writepage workqueue_activate_work workqueue_bh_budget_yield " +
	"workqueue_cpu_intensive workqueue_execute_end workqueue_execute_start workqueue_mayday " +
	"workqueue_queue_work workqueue_rescued write_msr writeback_bdi_register " +
	"writeback_dirty_folio writeback_dirty_inode writeback_dirty_inode_enqueue " +
	"writeback_dirty_inode_start writeback_exec writeback_lazytime writeback_lazytime_iput " +
	"writeback_mark_inode_dirty writeback_pages_written writeback_queue writeback_queue_io " +
	"writeback_sb_inodes_requeue writeback_single_inode writeback_single_inode_start " +
	"writeback_start writeback_wait writeback_wake_background writeback_write_inode " +
	"writeback_write_inode_start writeback_written x86_fpu_after_restore x86_fpu_after_save " +
	"x86_fpu_before_restore x86_fpu_before_save x86_fpu_copy_dst x86_fpu_copy_src " +
	"x86_fpu_dropped x86_fpu_init_state x86_fpu_regs_activated x86_fpu_regs_deactivated " +
	"x86_fpu_xstate_check_failed x86_platform_ipi_entry x86_platform_ipi_exit xdp_bulk_tx " +
	"xdp_cpumap_enqueue xdp_cpumap_kthread xdp_devmap_xmit xdp_exception xdp_redirect " +
	"xdp_redirect_err xdp_redirect_map xdp_redirect_map_err "
